"""The local loop: what `just ci` and `just test` run, the debug-info setting of
local builds, and the order of the pre-commit hooks."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JUSTFILE = (REPO / "justfile").read_text(encoding="utf-8")
HOOKS = (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8")
JUST = shutil.which("just")


def _dependencies(recipe: str) -> list[str]:
    found = re.search(rf"^{recipe}:(.*)$", JUSTFILE, re.MULTILINE)
    assert found, recipe
    return str(found[1]).split()


def test_ci_runs_both_suites_once_under_coverage() -> None:
    assert _dependencies("ci") == ["lint", "contract", "cov", "changelog-check", "docs-check"]
    # What `test` ran besides the contract check, coverage runs too: each
    # Rust package it tests, and the whole Python suite.
    assert _dependencies("cov") == ["cov-rust", "cov-py"]
    packages = set(re.findall(r"cargo llvm-cov nextest -p (agentconnect-[a-z]+) ", JUSTFILE))
    members = re.search(r"^members = \[(.*?)\]", (REPO / "Cargo.toml").read_text(), re.M | re.S)
    assert members
    workspace = {
        re.search(r'^name = "(.*)"', (REPO / m / "Cargo.toml").read_text(), re.M)[1]  # ty: ignore[not-subscriptable]
        for m in re.findall(r'"([^"]+)"', members[1])
    }
    # core-py: `test-rust` leaves it out too. runtime-wasm: empty on a native
    # target (its code is wasm32-only), and `just wasm` tests it in Node.
    assert packages == workspace - {"agentconnect-core-py", "agentconnect-runtime-wasm"}


def test_the_contract_check_comes_first_in_test() -> None:
    assert _dependencies("test") == ["contract", "test-rust", "test-py"]


@pytest.mark.skipif(JUST is None, reason="needs just")
@pytest.mark.parametrize(
    ("env", "debug"),
    [
        ({}, "line-tables-only"),
        ({"CI": "true"}, "true"),  # Cargo's default: the coverage job keeps it
        ({"CI": "true", "CARGO_PROFILE_DEV_DEBUG": "line-tables-only"}, "line-tables-only"),
        ({"CARGO_PROFILE_DEV_DEBUG": "full"}, "full"),
    ],
)
def test_local_debug_builds_keep_line_tables_only(env: dict[str, str], debug: str) -> None:
    clean = {k: v for k, v in os.environ.items() if k not in ("CI", "CARGO_PROFILE_DEV_DEBUG")}
    got = subprocess.run(
        [str(JUST), "--justfile", str(REPO / "justfile"), "--evaluate", "CARGO_PROFILE_DEV_DEBUG"],
        env={**clean, **env},
        capture_output=True,
        text=True,
        check=True,
    )
    assert got.stdout == debug


@pytest.mark.skipif(JUST is None, reason="needs just")
@pytest.mark.parametrize("recipe", ["licences", "cov-rust", "cov-py", "cov-baseline"])
def test_recipes_write_their_reports_where_cargo_target_dir_says(
    recipe: str, tmp_path: Path
) -> None:
    """The licence report and the coverage reports are written in the cargo target
    directory, so that with CARGO_TARGET_DIR set a checkout is left with no
    `target/` of its own to fill the disk it is on."""

    def plan(env: dict[str, str]) -> str:
        clean = {k: v for k, v in os.environ.items() if k != "CARGO_TARGET_DIR"}
        got = subprocess.run(
            [str(JUST), "--justfile", str(REPO / "justfile"), "--dry-run", recipe],
            env={**clean, **env},
            capture_output=True,
            text=True,
            check=True,
        )
        return got.stderr

    elsewhere = tmp_path / "build"
    moved = plan({"CARGO_TARGET_DIR": str(elsewhere)})
    assert str(elsewhere) in moved
    assert not re.search(r"(?<![\w/.-])target/(cov|licences)", moved), moved
    # Without it, the reports are in `target/`, as the CI job that keeps them expects.
    assert re.search(r"(?<![\w/.-])target/(cov|licences)/", plan({}))


def _priorities() -> dict[str, int | None]:
    """Each pre-commit-stage hook's ``priority``."""
    found: dict[str, int | None] = {}
    for part in re.split(r"^\s+- id: ", HOOKS, flags=re.M)[1:]:
        name = part.split("\n", 1)[0]
        block = part.split("\n  - repo:", 1)[0]
        stages = re.search(r"stages: \[([^\]]*)\]", block)
        if stages and "pre-commit" not in stages[1]:
            continue
        priority = re.search(r"^\s+priority: (\d+)$", block, re.M)
        found[name] = int(priority[1]) if priority else None
    return found


def test_cheap_hooks_run_first_and_the_cargo_hooks_last_one_at_a_time() -> None:
    assert re.search(r"^fail_fast: true$", HOOKS, re.M)
    priorities = _priorities()
    # An unset priority is the hook's position, which would interleave.
    assert not [name for name, p in priorities.items() if p is None]
    numbered = {name: p for name, p in priorities.items() if p is not None}
    rewriting = [
        "trailing-whitespace",
        "end-of-file-fixer",
        "ruff-check",
        "ruff-format",
        "taplo-format",
        "typos",
    ]
    cargo = ["cargo-fmt", "cargo-shear", "cargo-clippy", "cargo-clippy-no-default", "cargo-doc"]
    # Hooks that rewrite files, and the Cargo hooks, each run alone.
    for name in (*rewriting, *cargo):
        assert list(numbered.values()).count(numbered[name]) == 1, name
    rest = {name: p for name, p in numbered.items() if name not in (*rewriting, *cargo)}
    assert max(numbered[n] for n in rewriting) < min(rest.values())
    assert max(rest.values()) < min(numbered[n] for n in cargo)
    assert [numbered[n] for n in cargo] == sorted(numbered[n] for n in cargo)


@pytest.mark.parametrize("recipe", ["test-py", "_cov-py-run", "nightly-py"])
def test_the_python_suite_keeps_its_temporary_files_in_ram(recipe: str) -> None:
    """The stores commit every write; on a disk the syncs alone take tests
    past their timeout (TESTING.md)."""
    body = re.search(rf"^{recipe}:.*\n((?:    .*\n)+)", JUSTFILE, re.MULTILINE)
    assert body, recipe
    (suite,) = [line for line in body[1].splitlines() if " pytest " in line]
    assert "scripts/ram-tmp.sh uv run " in suite


@pytest.mark.parametrize("recipe", ["test-rust", "_cov-rust-run"])
def test_the_rust_suites_keep_their_temporary_files_in_ram(recipe: str) -> None:
    """The stores commit every write; on a disk the runtime's SQLCipher vector
    tests took 13 to 20 s against 0.8 s, and timed out under load."""
    body = re.search(rf"^{recipe}:.*\n((?:    .*\n)+)", JUSTFILE, re.MULTILINE)
    assert body, recipe
    runs = [line.strip() for line in body[1].splitlines() if "cargo " in line]
    assert runs
    assert all(line.startswith("scripts/ram-tmp.sh cargo ") for line in runs), runs
