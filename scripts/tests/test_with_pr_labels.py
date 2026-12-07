"""Tests for scripts/hooks/with-pr-labels.sh: the pre-push changelog and docs
checks see the skip labels of the branch's pull request, as CI does.

A fake `gh` on PATH answers for GitHub and counts how often it is asked; the
command run is one that prints the three variables.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "hooks" / "with-pr-labels.sh"
CONFIG = (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8")

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("bash", "git")), reason="needs bash and git"
)

# `gh pr list --head <branch> --state open --limit 1 --json … --jq …`: the label
# names, one a line, as the real one prints them with that --jq.
FAKE_GH = """#!/bin/sh
echo "gh $*" >>"$GH_LOG"
[ -z "${GH_FAIL:-}" ] || { echo "HTTP 502" >&2; exit 1; }
[ "$1 $2" = "pr list" ] || exit 99
head=""
while [ $# -gt 0 ]; do
    [ "$1" = "--head" ] && head="$2"
    shift
done
eval "printf '%s' \\"\\${LABELS_$(printf '%s' "$head" | tr -c 'A-Za-z0-9' '_')-}\\""
"""
SHOW = (
    'echo "changelog=${SKIP_CHANGELOG-unset} docs=${SKIP_DOCS-unset} readme=${SKIP_README-unset}"'
)


class Checkout:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.work = tmp_path / "work"
        self.work.mkdir()
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        gh.write_text(FAKE_GH, encoding="utf-8")
        gh.chmod(0o755)
        self.env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("GIT_", "PRE_COMMIT_", "SKIP_", "LABELS_"))
        }
        self.env |= {
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GH_LOG": str(tmp_path / "gh.log"),
        }
        self.git("init", "-q", "--initial-branch=main")
        self.git(
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.test",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "base",
        )
        self.git("switch", "-qc", "feat/x")

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.work, env=self.env, capture_output=True, text=True, check=True
        ).stdout.strip()

    def run(self, *command: str, **env: str) -> subprocess.CompletedProcess[str]:
        """The wrapper around ``command`` (by default one that shows the variables)."""
        return subprocess.run(
            ["bash", str(SCRIPT), *(command or ("bash", "-c", SHOW))],
            cwd=self.work,
            env=self.env | env,
            capture_output=True,
            text=True,
            check=False,
        )

    def asked(self) -> list[str]:
        log = self.tmp / "gh.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@pytest.fixture
def checkout(tmp_path: Path) -> Checkout:
    return Checkout(tmp_path)


def _shown(result: subprocess.CompletedProcess[str]) -> str:
    assert result.returncode == 0, result.stderr
    return result.stdout.strip().splitlines()[-1]


@pytest.mark.parametrize(
    ("labels", "shown"),
    [
        ("skip-changelog\n", "changelog=true docs=unset readme=unset"),
        ("skip-docs\n", "changelog=unset docs=true readme=unset"),
        ("skip-readme\n", "changelog=unset docs=unset readme=true"),
        ("bug\nskip-changelog\nskip-docs\nskip-readme\n", "changelog=true docs=true readme=true"),
        ("", "changelog=unset docs=unset readme=unset"),
        ("bug\nmacos\n", "changelog=unset docs=unset readme=unset"),
    ],
)
def test_each_skip_label_of_the_pull_request_sets_its_variable(
    checkout: Checkout, labels: str, shown: str
) -> None:
    result = checkout.run(LABELS_feat_x=labels)
    assert _shown(result) == shown
    (asked,) = checkout.asked()
    assert asked.startswith("gh pr list --head feat/x --state open --limit 1 --json ")


@pytest.mark.parametrize(
    "label",
    [
        "skip-changelog-later",
        "no-skip-changelog",
        "skip-changelogs",
        "Skip-Changelog",
        "skip changelog",
    ],
)
def test_a_label_that_only_looks_like_one_waives_nothing(checkout: Checkout, label: str) -> None:
    result = checkout.run(LABELS_feat_x=f"{label}\n")
    assert _shown(result) == "changelog=unset docs=unset readme=unset"


def test_it_says_which_label_waived_which_check(checkout: Checkout) -> None:
    result = checkout.run(LABELS_feat_x="skip-docs\n")
    assert (
        "with-pr-labels: the pull request of feat/x has the skip-docs label: SKIP_DOCS=true"
    ) in result.stdout


@pytest.mark.parametrize("value", ["true", "false", "", "0"])
def test_a_variable_that_is_set_is_left_as_it_is_whatever_the_labels_say(
    checkout: Checkout, value: str
) -> None:
    """`SKIP_DOCS=true git push` still waives, and `SKIP_DOCS=false` still insists."""
    labelled = checkout.run(LABELS_feat_x="skip-docs\nskip-readme\n", SKIP_DOCS=value)
    assert _shown(labelled) == f"changelog=unset docs={value} readme=true"
    # The same without the labels (and without the answer kept from just now).
    Path(checkout.work / checkout.git("rev-parse", "--git-path", "ac-pr-labels")).unlink()
    plain = checkout.run(LABELS_feat_x="", SKIP_DOCS=value)
    assert _shown(plain) == f"changelog=unset docs={value} readme=unset"


def test_the_branch_is_the_one_the_push_updates_not_the_one_checked_out(
    checkout: Checkout,
) -> None:
    """The train pushes a PR's branch from a branch of its own."""
    checkout.git("switch", "-qc", "merge-train/pr-7")
    result = checkout.run(
        PRE_COMMIT_REMOTE_BRANCH="refs/heads/feat/x",
        LABELS_feat_x="skip-changelog\n",
        LABELS_merge_train_pr_7="skip-docs\n",
    )
    assert _shown(result) == "changelog=true docs=unset readme=unset"


@pytest.mark.parametrize("failure", ["gh-fails", "no-gh"])
def test_when_the_labels_cant_be_read_nothing_is_waived(checkout: Checkout, failure: str) -> None:
    env = {"LABELS_feat_x": "skip-changelog\nskip-docs\nskip-readme\n"}
    if failure == "gh-fails":
        env["GH_FAIL"] = "1"
    else:
        (checkout.tmp / "bin" / "gh").unlink()
        tools = checkout.tmp / "tools"
        tools.mkdir()
        for tool in ("bash", "git", "date", "cat", "grep", "printenv"):
            found = shutil.which(tool)
            assert found is not None, tool
            (tools / tool).symlink_to(found)
        env["PATH"] = str(tools)
    result = checkout.run(**env)
    assert _shown(result) == "changelog=unset docs=unset readme=unset"
    # And the check itself still runs, and still decides.
    failing = checkout.run("bash", "-c", "exit 3", **env)
    assert failing.returncode == 3


@pytest.mark.parametrize(
    "branch", ["main", "HEAD", "refs/heads/main", "feat x", "$(touch pwned)", "-x"]
)
def test_no_pull_request_is_looked_up_for_main_or_a_name_that_is_no_branch(
    checkout: Checkout, branch: str
) -> None:
    result = checkout.run(PRE_COMMIT_REMOTE_BRANCH=branch)
    assert _shown(result) == "changelog=unset docs=unset readme=unset"
    assert checkout.asked() == []
    assert not (checkout.work / "pwned").exists()


def test_the_two_checks_of_one_push_ask_github_once(checkout: Checkout) -> None:
    for _ in range(2):
        assert _shown(checkout.run(LABELS_feat_x="skip-changelog\n")).startswith("changelog=true")
    assert len(checkout.asked()) == 1
    # Another branch is another question.
    checkout.git("switch", "-qc", "feat/y")
    assert _shown(checkout.run(LABELS_feat_y="skip-docs\n")) == (
        "changelog=unset docs=true readme=unset"
    )
    assert len(checkout.asked()) == 2


def test_an_answer_that_waives_nothing_is_asked_for_again(checkout: Checkout) -> None:
    """A push is refused, the label is added, and the very next push counts it."""
    assert _shown(checkout.run(LABELS_feat_x="")) == "changelog=unset docs=unset readme=unset"
    after = checkout.run(LABELS_feat_x="skip-changelog\n")
    assert _shown(after) == "changelog=true docs=unset readme=unset"
    assert len(checkout.asked()) == 2


def test_a_kept_answer_is_not_used_after_half_a_minute(checkout: Checkout) -> None:
    assert _shown(checkout.run(LABELS_feat_x="skip-docs\n")).endswith("docs=true readme=unset")
    kept = Path(checkout.git("rev-parse", "--git-path", "ac-pr-labels"))
    kept = kept if kept.is_absolute() else checkout.work / kept
    stamp, rest = kept.read_text(encoding="utf-8").split("\n", 1)
    for old in (int(stamp) - 31, int(stamp) + 600):
        kept.write_text(f"{old}\n{rest}", encoding="utf-8")
        result = checkout.run(LABELS_feat_x="")
        assert _shown(result) == "changelog=unset docs=unset readme=unset"
    assert len(checkout.asked()) == 3


@pytest.mark.parametrize("content", ["", "nonsense", "x\nfeat/x\nskip-docs\n", "\n\n\n"])
def test_a_kept_answer_that_is_damaged_is_not_believed(checkout: Checkout, content: str) -> None:
    kept = Path(checkout.git("rev-parse", "--git-path", "ac-pr-labels"))
    kept = kept if kept.is_absolute() else checkout.work / kept
    kept.write_text(content, encoding="utf-8")
    result = checkout.run(LABELS_feat_x="")
    assert _shown(result) == "changelog=unset docs=unset readme=unset"
    assert len(checkout.asked()) == 1


def test_the_command_gets_its_arguments_and_gives_back_its_status(checkout: Checkout) -> None:
    result = checkout.run("bash", "-c", 'echo "$1|$2"; exit 7', "x", "a b", "c")
    assert result.returncode == 7
    assert result.stdout.endswith("a b|c\n")
    assert checkout.run().returncode == 0
    usage = subprocess.run(
        ["bash", str(SCRIPT)],
        cwd=checkout.work,
        env=checkout.env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert usage.returncode == 2


def test_the_real_checks_are_waived_through_it(checkout: Checkout) -> None:
    """scripts/check-changelog.sh reads SKIP_CHANGELOG as before; the wrapper is
    what sets it. (The branch here has no fragment and one user-facing commit.)"""
    shutil.copytree(
        REPO / "scripts", checkout.work / "scripts", ignore=shutil.ignore_patterns("tests")
    )
    (checkout.work / "changelog.d").mkdir()
    checkout.git("add", "-A")
    checkout.git(
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.test",
        "commit",
        "-qm",
        "feat(core): something a user sees",
    )
    check = str(REPO / "scripts" / "check-changelog.sh")
    without = checkout.run("bash", check, "main", LABELS_feat_x="")
    assert without.returncode != 0
    waived = checkout.run("bash", check, "main", LABELS_feat_x="skip-changelog\n")
    assert waived.returncode == 0, waived.stdout + waived.stderr
    assert "changelog: skipped (skip-changelog label)" in waived.stdout


def test_both_pre_push_checks_go_through_it_and_ci_does_not() -> None:
    assert "        entry: scripts/hooks/with-pr-labels.sh scripts/check-changelog.sh\n" in CONFIG
    assert (
        "        entry: scripts/hooks/with-pr-labels.sh uv run --no-project python "
        "scripts/check_docs.py\n"
    ) in CONFIG
    # CI reads the labels itself, from the API, in the step that runs each check.
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "with-pr-labels" not in ci
