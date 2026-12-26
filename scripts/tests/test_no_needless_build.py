"""A script that needs no package of the project runs without it: in a checkout
whose environment is behind, `uv run` would first build the native module, which
takes minutes, to check a piece of text."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
#: The scripts that import the project's packages, and so need them built.
NEEDS_THE_PROJECT = {"gen_reference.py", "keychain_probe.py"}
UV_RUN = re.compile(r"\buv run\b([^\n|;&]*?)\bscripts/(\w+\.py)")


def test_a_script_that_needs_no_package_runs_without_the_project() -> None:
    files = [
        REPO / "justfile",
        REPO / ".pre-commit-config.yaml",
        *REPO.glob("scripts/**/*.sh"),
        *REPO.glob(".github/**/*.yml"),
    ]
    found = 0
    wrong = []
    for path in files:
        # A command continued on the next line is one command.
        text = path.read_text(encoding="utf-8").replace("\\\n", " ").replace('"$root/', "")
        for options, script in UV_RUN.findall(text):
            found += 1
            if script not in NEEDS_THE_PROJECT and "--no-project" not in options:
                wrong.append(f"{path.relative_to(REPO)}: {script}")
    assert found > 10, "the pattern no longer finds the commands"
    assert wrong == []
