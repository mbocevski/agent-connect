"""The recipe the merge train runs in a pull request's checkout is the train's
own, with the real `just`: a checkout's own justfile and scripts are whatever
that branch had when it left main."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "merge-train.sh"


@pytest.mark.skipif(shutil.which("just") is None, reason="needs just")
def test_a_stale_or_broken_copy_in_the_prs_checkout_is_never_run(tmp_path: Path) -> None:
    """The real `just`, the real recipe: a checkout whose own justfile and script
    are another version (here, one that leaves a mark and fails) gets the
    train's."""
    mine = tmp_path / "train"
    theirs = tmp_path / "pr-checkout"
    for root, mark, status in ((mine, "the train's copy", 0), (theirs, "the branch's copy", 1)):
        (root / "scripts").mkdir(parents=True)
        script = root / "scripts" / "update-branch.sh"
        script.write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"{mark} for PR $1 in $PWD\" >>'{tmp_path}/ran'\n"
            f"exit {status}\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
    real = (SCRIPT.parent.parent / "justfile").read_text(encoding="utf-8")
    recipe = re.search(r"^update-branch pr:\n(?:    .*\n)+", real, flags=re.M)
    assert recipe is not None
    (mine / "justfile").write_text(recipe.group(0), encoding="utf-8")
    # The checkout's own: the recipe as it was before, running its own script.
    (theirs / "justfile").write_text(
        "update-branch pr:\n    scripts/update-branch.sh {{ pr }}\n", encoding="utf-8"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("JUST_", "GIT_"))}
    done = subprocess.run(
        [
            "just",
            "--justfile",
            str(mine / "justfile"),
            "--working-directory",
            str(theirs),
            "update-branch",
            "7",
        ],
        cwd=theirs,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    ran = (tmp_path / "ran").read_text(encoding="utf-8").splitlines()
    assert ran == [f"the train's copy for PR 7 in {theirs}"]
    # Without naming the justfile, as the train used to: the branch's copy runs.
    plain = subprocess.run(
        ["just", "update-branch", "7"],
        cwd=theirs,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert plain.returncode == 1
    assert (
        (tmp_path / "ran")
        .read_text(encoding="utf-8")
        .splitlines()[-1]
        .startswith("the branch's copy")
    )
