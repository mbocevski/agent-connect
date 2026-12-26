"""`scripts/cov.sh`: the coverage build is compiled outside the suite lock, and
the tests run on it inside."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JUSTFILE = (REPO / "justfile").read_text(encoding="utf-8")

pytestmark = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("bash", "flock", "nice")), reason="needs bash and flock"
)

# Notes each call: the recipe, whether it may reuse a build, and which of the
# lock files is held while it runs.
FAKE_JUST = """#!/usr/bin/env bash
held=""
for f in "$LOCKS"/suite "$LOCKS"/suite.build-1 "$LOCKS"/suite.build-2 "$LOCKS"/suite.build-train; do
    [[ -e "$f" ]] && ! flock -n "$f" true && held="$held ${f##*/}"
done
echo "$1 prebuilt=${AC_COV_PREBUILT:-} held=${held# }" >>"$LOCKS/calls"
[[ "$1" != "${FAIL_RECIPE:-}" ]]
"""


def _cov(tmp_path: Path, *args: str, **extra: str) -> tuple[int, list[str]]:
    just = tmp_path / "just"
    just.write_text(FAKE_JUST, encoding="utf-8")
    just.chmod(0o755)
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "AC_"))},
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "AC_SUITE_LOCK": str(tmp_path / "suite"),
        "LOCKS": str(tmp_path),
        **extra,
    }
    done = subprocess.run(["bash", str(REPO / "scripts" / "cov.sh"), *args], env=env, check=False)
    calls = tmp_path / "calls"
    return done.returncode, calls.read_text().splitlines() if calls.is_file() else []


def test_the_build_is_outside_the_suite_lock_and_the_tests_are_inside(tmp_path: Path) -> None:
    status, calls = _cov(tmp_path)
    assert status == 0
    assert calls == ["cov-build prebuilt= held=suite.build-1", "cov prebuilt=1 held=suite"]


def test_a_build_that_fails_never_takes_the_suite_lock(tmp_path: Path) -> None:
    status, calls = _cov(tmp_path, "cov-rust", FAIL_RECIPE="cov-build")
    assert status != 0
    assert calls == ["cov-build prebuilt= held=suite.build-1"]


def test_only_coverage_recipes_are_run(tmp_path: Path) -> None:
    assert _cov(tmp_path, "test") == (2, [])


def _body(recipe: str) -> str:
    found = re.search(rf"^{recipe}:.*\n((?:    .*\n)+)", JUSTFILE, re.MULTILINE)
    assert found, recipe
    return str(found[1])


def test_the_build_compiles_every_package_the_run_tests() -> None:
    tested = re.findall(r"llvm-cov nextest -p (\S+)", _body("_cov-rust-run"))
    assert len(tested) == 4
    assert re.findall(r"llvm-cov nextest -p (\S+)", _body("cov-build")) == tested
    assert "just build-relay-dev" in _body("cov-build")


def test_a_run_of_the_prebuilt_one_keeps_it_and_drops_the_last_packages_data() -> None:
    lines = _body("_cov-rust-run").splitlines()
    for i, line in enumerate(lines):
        if "llvm-cov nextest" in line:
            assert "{{ cov_keep }}" in line
            assert lines[i - 1].strip() == "{{ cov_forget }}"
    # CI sets neither, and runs as before.
    assert "AC_COV_PREBUILT" not in (REPO / ".github" / "workflows" / "ci.yml").read_text()
