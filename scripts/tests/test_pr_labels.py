"""Opening a pull request with its labels (`just pr skip-changelog`), and the
CI jobs that read those labels when they run.

`gh pr create --label` creates the pull request and adds the labels in a
second call, so a workflow that started on `labeled` ran twice for every such
pull request and cancelled the first run. The changelog and docs steps read
the labels from the API instead, and labels are no longer triggers."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github" / "workflows" / "ci.yml"
PR_SH = REPO / "scripts" / "pr.sh"
JUSTFILE = REPO / "justfile"

FAKE_GIT = """#!/bin/sh
echo "git $*" >>"$LOG"
case "$1 $2" in
"rev-parse --abbrev-ref") echo "${BRANCH:-feat/x}" ;;
"rev-parse HEAD") echo "${COMMITS:-c1}" | tr ' ' '\\n' | tail -n 1 ;;
"rev-list --reverse") echo "${COMMITS:-c1}" | tr ' ' '\\n' ;;
"log -1")
    case "$3" in
    --format=%s) echo "subject of $4" ;;
    --format=%b) echo "body of $4" ;;
    esac ;;
"push -u") echo "ssh=${GIT_SSH_COMMAND:-}" >>"$LOG"
    echo "skips=${SKIP_CHANGELOG-unset},${SKIP_DOCS-unset},${SKIP_README-unset}" >>"$LOG" ;;
"status --porcelain") echo " M x" ;; # not clean: the tests before the push are skipped
"config --get") if [ -n "${SSH_CONFIGURED:-}" ]; then echo "$SSH_CONFIGURED"; fi ;;
esac
"""

FAKE_GH = """#!/bin/sh
echo "gh $*" >>"$LOG"
case "$1 $2" in
"label list") printf 'skip-changelog\\nskip-docs\\nskip-readme\\ndo-not-merge\\n' ;;
"pr list")
    case "$*" in
    *headRefOid*)
        if [ -n "${LIST_FAIL:-}" ]; then echo "HTTP 502" >&2; exit 1; fi
        echo "${OPEN_PRS_JSON:-[]}" ;;
    *) if [ -n "${OPEN_URL:-}" ]; then echo "$OPEN_URL"; fi ;;
    esac ;;
"pr create") echo "https://example.com/pull/9" ;;
"api "*)
    if [ -n "${GH_FAIL:-}" ]; then echo "HTTP 500" >&2; exit 1; fi
    printf "%s" "${LABELS:-}" ;;
esac
"""


def _bin(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in (("git", FAKE_GIT), ("gh", FAKE_GH)):
        tool = bin_dir / name
        tool.write_text(body, encoding="utf-8")
        tool.chmod(0o700)
    return bin_dir


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    # Nothing of a push that these tests run inside: a train exports the SKIP_
    # variables for its own pushes, and the hook runner the PRE_COMMIT_ ones.
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "SKIP_", "PRE_COMMIT_"))
    }
    env["PATH"] = f"{_bin(tmp_path)}{os.pathsep}{env['PATH']}"
    env["LOG"] = str(tmp_path / "calls")
    return env | extra


def _pr(tmp_path: Path, *labels: str, **extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(PR_SH), *labels],
        capture_output=True,
        text=True,
        env=_env(tmp_path, **extra),
        check=False,
    )


def _calls(tmp_path: Path) -> list[str]:
    log = tmp_path / "calls"
    return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


KEEPALIVE = "ssh=ssh -o ServerAliveInterval=20 -o ServerAliveCountMax=6"


def test_the_push_keeps_its_ssh_connection_alive_through_the_hooks(tmp_path: Path) -> None:
    result = _pr(tmp_path)
    assert result.returncode == 0, result.stderr
    assert KEEPALIVE in _calls(tmp_path)


@pytest.mark.parametrize(
    ("setting", "seen"),
    [
        ({"GIT_SSH_COMMAND": "ssh -i key"}, "ssh=ssh -i key"),
        ({"GIT_SSH": "/usr/bin/my-ssh"}, "ssh="),
        ({"SSH_CONFIGURED": "ssh -J jump"}, "ssh="),
    ],
)
def test_the_callers_own_choice_of_ssh_is_left_alone(
    tmp_path: Path, setting: dict[str, str], seen: str
) -> None:
    result = _pr(tmp_path, **setting)
    assert result.returncode == 0, result.stderr
    assert seen in _calls(tmp_path)
    assert KEEPALIVE not in _calls(tmp_path)


def test_a_pull_request_without_labels_is_opened_as_before(tmp_path: Path) -> None:
    result = _pr(tmp_path)
    assert result.returncode == 0, result.stderr
    calls = _calls(tmp_path)
    assert "git push -u origin feat/x" in calls
    assert "gh pr create --title subject of c1 --body body of c1 --base main --head feat/x" in calls
    assert not any(c.startswith("gh label list") for c in calls)
    assert result.stdout.strip() == "https://example.com/pull/9"


@pytest.mark.parametrize(
    ("labels", "skips"),
    [
        ((), "skips=unset,unset,unset"),
        (("skip-changelog",), "skips=true,unset,unset"),
        (("skip-docs",), "skips=unset,true,unset"),
        (("skip-readme",), "skips=unset,unset,true"),
        (("skip-changelog", "skip-docs", "skip-readme"), "skips=true,true,true"),
        (("do-not-merge",), "skips=unset,unset,unset"),
    ],
)
def test_a_skip_label_given_to_just_pr_waives_its_check_for_that_push(
    tmp_path: Path, labels: tuple[str, ...], skips: str
) -> None:
    """The pre-push hook reads the labels from the pull request, and on the first
    push there is none yet: the label is on the command line."""
    result = _pr(tmp_path, *labels)
    assert result.returncode == 0, result.stderr
    assert skips in _calls(tmp_path)


@pytest.mark.parametrize("value", ["false", "true", ""])
def test_a_variable_set_by_hand_is_not_changed_by_a_label(tmp_path: Path, value: str) -> None:
    result = _pr(tmp_path, "skip-changelog", "skip-docs", SKIP_CHANGELOG=value)
    assert result.returncode == 0, result.stderr
    assert f"skips={value},true,unset" in _calls(tmp_path)


@pytest.mark.parametrize("version", ["0.1.0a8", "1.2.3", "0.2.0rc1", "0.2.0b2"])
def test_a_release_pr_is_opened_against_its_release_branch(tmp_path: Path, version: str) -> None:
    """`just release-branch` makes `release/<version>` on GitHub and
    `release-prep/<version>` here for the release PR."""
    result = _pr(tmp_path, BRANCH=f"release-prep/{version}")
    assert result.returncode == 0, result.stderr
    assert f"--base release/{version} --head release-prep/{version}" in _create(tmp_path)


def test_a_release_pr_takes_its_labels_with_it(tmp_path: Path) -> None:
    result = _pr(tmp_path, "skip-docs", BRANCH="release-prep/1.2.3")
    assert result.returncode == 0, result.stderr
    assert "--base release/1.2.3 --head release-prep/1.2.3 --label skip-docs" in _create(tmp_path)


@pytest.mark.parametrize(
    "branch",
    [
        "release-prep/1.0",
        "release-prep/1.0.0.dev0",
        "release-prep/1.0.0/x",
        "release-prep/v1.0.0",
        "x/release-prep/1.0.0",
        "release/1.0.0",
        "release-prep",
        "feat/release-prep",
    ],
)
def test_any_other_branch_goes_against_main(tmp_path: Path, branch: str) -> None:
    result = _pr(tmp_path, BRANCH=branch)
    assert result.returncode == 0, result.stderr
    assert f"--base main --head {branch}" in _create(tmp_path)


def test_every_label_goes_on_the_create_call(tmp_path: Path) -> None:
    result = _pr(tmp_path, "skip-changelog", "skip-docs")
    assert result.returncode == 0, result.stderr
    assert (
        "gh pr create --title subject of c1 --body body of c1 --base main --head feat/x"
        " --label skip-changelog --label skip-docs"
    ) in _calls(tmp_path)


def _open(*heads: str, forks: tuple[str, ...] = ()) -> str:
    """The open PRs the fake `gh pr list` answers with: this repository's own,
    then fork PRs."""
    return json.dumps(
        [{"headRefOid": h, "isCrossRepository": False} for h in heads]
        + [{"headRefOid": h, "isCrossRepository": True} for h in forks]
    )


def _create(tmp_path: Path) -> str:
    (call,) = [c for c in _calls(tmp_path) if c.startswith("gh pr create")]
    return call


def test_a_branch_stacked_on_another_pr_takes_its_title_from_its_own_first_commit(
    tmp_path: Path,
) -> None:
    """c1 and c2 belong to the base PR (c2 is its head), c3 and c4 are this
    branch's own: the title and body come from c3, not from the base's c1."""
    result = _pr(tmp_path, COMMITS="c1 c2 c3 c4", OPEN_PRS_JSON=_open("c2"))
    assert result.returncode == 0, result.stderr
    assert "--title subject of c3 --body body of c3" in _create(tmp_path)


def test_a_branch_stacked_two_deep_starts_after_the_newest_base(tmp_path: Path) -> None:
    result = _pr(tmp_path, COMMITS="c1 c2 c3 c4 c5", OPEN_PRS_JSON=_open("c2", "c4"))
    assert result.returncode == 0, result.stderr
    assert "--title subject of c5 --body body of c5" in _create(tmp_path)


def test_a_branch_with_no_open_base_takes_its_oldest_commit(tmp_path: Path) -> None:
    result = _pr(tmp_path, COMMITS="c1 c2 c3", OPEN_PRS_JSON=_open("other"))
    assert result.returncode == 0, result.stderr
    assert "--title subject of c1 --body body of c1" in _create(tmp_path)


def test_a_branch_whose_head_is_another_prs_head_falls_back_to_the_head(tmp_path: Path) -> None:
    result = _pr(tmp_path, COMMITS="c1 c2", OPEN_PRS_JSON=_open("c2"))
    assert result.returncode == 0, result.stderr
    assert "--title subject of c2 --body body of c2" in _create(tmp_path)


def test_an_unknown_label_fails_before_anything_is_pushed(tmp_path: Path) -> None:
    result = _pr(tmp_path, "skip-changelog", "skip-everything")
    assert result.returncode == 1
    assert "no label 'skip-everything'" in result.stderr
    calls = _calls(tmp_path)
    assert not any(c.startswith("git push") for c in calls)
    assert not any(c.startswith("gh pr create") for c in calls)


def test_a_label_that_only_contains_a_known_one_is_unknown(tmp_path: Path) -> None:
    assert _pr(tmp_path, "skip").returncode == 1
    assert _pr(tmp_path, "skip-changelog-now").returncode == 1


def test_labels_are_added_to_a_pull_request_that_is_already_open(tmp_path: Path) -> None:
    url = "https://example.com/pull/7"
    result = _pr(tmp_path, "skip-readme", OPEN_URL=url)
    assert result.returncode == 0, result.stderr
    calls = _calls(tmp_path)
    assert f"gh pr edit {url} --add-label skip-readme" in calls
    assert not any(c.startswith("gh pr create") for c in calls)
    assert result.stdout.strip() == url
    assert "re-run" in result.stderr


def test_an_open_pull_request_without_labels_is_only_shown(tmp_path: Path) -> None:
    result = _pr(tmp_path, OPEN_URL="https://example.com/pull/7")
    assert result.returncode == 0, result.stderr
    assert not any(c.startswith("gh pr edit") for c in _calls(tmp_path))


def test_main_is_refused_before_anything_runs(tmp_path: Path) -> None:
    result = _pr(tmp_path, "skip-changelog", BRANCH="main")
    assert result.returncode == 1
    assert "create a branch first" in result.stderr
    assert not any(c.startswith(("git push", "gh ")) for c in _calls(tmp_path))


@pytest.mark.skipif(shutil.which("just") is None, reason="needs just")
def test_just_pr_passes_its_labels_on() -> None:
    result = subprocess.run(
        ["just", "--justfile", str(JUSTFILE), "--dry-run", "pr", "skip-changelog", "skip-docs"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "scripts/pr.sh skip-changelog skip-docs" in result.stderr


# --- the CI jobs read the labels when they run ---


def _jobs() -> dict[str, str]:
    body = CI.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z][a-z-]*):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def _label_step(step: str) -> str:
    """The `run:` of the named step of `quick-checks`, with its last line (the
    check the labels are for) replaced by one that records the SKIP_* variables
    the step set for it."""
    body = _jobs()["quick-checks"]
    match = re.search(
        rf"^ {{6}}- name: {re.escape(step)}\n(?: {{8}}.*\n|\n)*?"
        r" {8}run: \|\n((?: {10}.*\n|\n)+)",
        body,
        flags=re.MULTILINE,
    )
    assert match is not None, step
    lines = [line[10:] for line in match.group(1).splitlines()]
    while lines and not lines[-1].strip():
        lines.pop()
    names = re.findall(
        r"[a-z-]+:([A-Z_]+)", next(line for line in lines if line.startswith("for pair in"))
    )
    lines[-1] = "env | grep -E '^(" + "|".join(names) + ')=\' | sort >> "$GITHUB_ENV"'
    return "\n".join(lines)


def _read_labels(
    tmp_path: Path, step: str, labels: str, **extra: str
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    github_env = tmp_path / "github_env"
    result = subprocess.run(
        ["bash", "-e", "-c", _label_step(step)],
        capture_output=True,
        text=True,
        env=_env(
            tmp_path,
            LABELS=labels,
            GITHUB_ENV=str(github_env),
            REPO="o/r",
            PR="7",
            **extra,
        ),
        check=False,
    )
    text = github_env.read_text(encoding="utf-8") if github_env.exists() else ""
    return result, dict(line.split("=", 1) for line in text.splitlines())


def test_labels_are_not_triggers_and_the_payload_is_not_read() -> None:
    text = CI.read_text(encoding="utf-8")
    types = re.search(r"pull_request:\n(?:\s+#.*\n)*\s+types: \[([^\]]*)\]", text)
    assert types is not None
    assert {t.strip() for t in types.group(1).split(",")} == {"opened", "synchronize", "reopened"}
    assert "pull_request.labels" not in text


def test_the_label_steps_may_read_pull_requests() -> None:
    body = _jobs()["quick-checks"]
    assert "pull-requests: read" in body
    assert "contents: read" in body, "a job's permissions replace the workflow's"
    assert body.count('gh api "repos/$REPO/issues/$PR/labels"') == 2
    # Set for the check's own step, never for the steps after it.
    assert "GITHUB_ENV" not in body


def test_the_changelog_step_sets_skip_changelog_from_the_current_labels(tmp_path: Path) -> None:
    result, env = _read_labels(tmp_path, "changelog", "dependencies\nskip-changelog\n")
    assert result.returncode == 0, result.stderr
    assert env == {"SKIP_CHANGELOG": "true"}
    (tmp_path / "github_env").unlink()
    _, env = _read_labels(tmp_path, "changelog", "do-not-merge\n")
    assert env == {"SKIP_CHANGELOG": "false"}
    (tmp_path / "github_env").unlink()
    _, env = _read_labels(tmp_path, "changelog", "")
    assert env == {"SKIP_CHANGELOG": "false"}


def test_the_docs_step_reads_its_two_labels_apart(tmp_path: Path) -> None:
    _, env = _read_labels(tmp_path, "docs", "skip-readme\n")
    assert env == {"SKIP_DOCS": "false", "SKIP_README": "true"}
    (tmp_path / "github_env").unlink()
    _, env = _read_labels(tmp_path, "docs", "skip-docs\nskip-readme\n")
    assert env == {"SKIP_DOCS": "true", "SKIP_README": "true"}


def test_a_label_that_only_contains_a_skip_label_does_not_skip(tmp_path: Path) -> None:
    _, env = _read_labels(tmp_path, "changelog", "skip-changelog-later\nno-skip-changelog\n")
    assert env == {"SKIP_CHANGELOG": "false"}


@pytest.mark.parametrize("step", ["changelog", "docs"])
def test_an_api_failure_fails_the_step_instead_of_skipping_a_check(
    tmp_path: Path, step: str
) -> None:
    result, env = _read_labels(tmp_path, step, "skip-changelog\n", GH_FAIL="1")
    assert result.returncode != 0
    assert env == {}


def test_a_fork_pr_headed_at_one_of_the_branches_commits_doesnt_move_the_pick(
    tmp_path: Path,
) -> None:
    """The commits are public, so a fork PR can name any of them as its head."""
    result = _pr(tmp_path, COMMITS="c1 c2 c3 c4", OPEN_PRS_JSON=_open("c2", forks=("c3",)))
    assert result.returncode == 0, result.stderr
    assert "--title subject of c3 --body body of c3" in _create(tmp_path)
    fork_only = tmp_path / "fork-only"
    fork_only.mkdir()
    result = _pr(fork_only, COMMITS="c1 c2 c3", OPEN_PRS_JSON=_open(forks=("c2",)))
    assert result.returncode == 0, result.stderr
    assert "--title subject of c1 --body body of c1" in _create(fork_only)


def test_a_base_pr_beyond_the_first_thirty_is_found(tmp_path: Path) -> None:
    """`gh pr list` returns 30 without --limit; the base is the 40th."""
    others = [f"x{i}" for i in range(39)]
    result = _pr(tmp_path, COMMITS="c1 c2 c3", OPEN_PRS_JSON=_open(*others, "c2"))
    assert result.returncode == 0, result.stderr
    assert "--title subject of c3 --body body of c3" in _create(tmp_path)
    calls = _calls(tmp_path)
    assert any("pr list --state open --limit 200" in c for c in calls)


def test_a_listing_that_cant_be_read_or_may_be_cut_off_is_not_guessed_from(
    tmp_path: Path,
) -> None:
    broken = _pr(tmp_path, COMMITS="c1 c2", LIST_FAIL="1")
    assert broken.returncode == 1
    assert "couldn't list the open PRs" in broken.stderr
    assert not any(c.startswith("gh pr create") for c in _calls(tmp_path))
    full = tmp_path / "full"
    full.mkdir()
    cut = _pr(full, COMMITS="c1 c2", OPEN_PRS_JSON=_open(*[f"x{i}" for i in range(200)]))
    assert cut.returncode == 1
    assert "200 or more open PRs" in cut.stderr
    assert not any(c.startswith("gh pr create") for c in _calls(full))


def test_the_tests_dont_inherit_a_pushs_own_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Run from a train's pre-push hook, with every check waived there, a test of
    the unset case must still see it unset."""
    for name in ("SKIP_CHANGELOG", "SKIP_DOCS", "SKIP_README", "PRE_COMMIT_REMOTE_BRANCH"):
        monkeypatch.setenv(name, "true")
    env = _env(tmp_path)
    assert not [name for name in env if name.startswith(("SKIP_", "PRE_COMMIT_", "GIT_"))]
    assert _env(tmp_path, SKIP_DOCS="false")["SKIP_DOCS"] == "false"
