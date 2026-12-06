"""The guard against serde_json's `preserve_order` (scripts/check_serde_json_order.py)."""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "check_serde_json_order.py"

CLEAN = """serde_json v1.0.154
├── serde_json feature "alloc"
│   └── schemars v1.2.3
│       └── schemars feature "default"
├── serde_json feature "default"
│   └── agentconnect-core v0.1.0 (/repo/core)
│       └── agentconnect-core feature "default" (command-line)
└── serde_json feature "std"
    └── agentconnect-core v0.1.0 (/repo/core) (*)
"""

ENABLED = """serde_json v1.0.154
├── serde_json feature "alloc"
│   └── schemars v1.2.3
├── serde_json feature "preserve_order"
│   └── schemars feature "preserve_order"
│       └── some-crate v0.3.0
│           └── agentconnect-runtime v0.1.0 (/repo/runtime)
└── serde_json feature "std"
    └── agentconnect-core v0.1.0 (/repo/core) (*)
"""


def _load():
    spec = importlib.util.spec_from_file_location("check_serde_json_order", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_serde_json_order"] = module
    spec.loader.exec_module(module)
    return module


check = _load()


def _run(args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def test_a_tree_without_the_feature_passes(tmp_path: Path) -> None:
    tree = tmp_path / "tree.txt"
    tree.write_text(CLEAN, encoding="utf-8")
    out = _run([str(tree)])
    assert out.returncode == 0, out.stderr
    assert "ok" in out.stdout


def test_a_tree_with_the_feature_fails_and_names_who_asks_for_it(tmp_path: Path) -> None:
    tree = tmp_path / "tree.txt"
    tree.write_text(ENABLED, encoding="utf-8")
    out = _run([str(tree)])
    assert out.returncode == 1
    assert "preserve_order" in out.stderr
    assert "some-crate" in out.stderr
    assert "agentconnect-runtime" in out.stderr
    # What follows the feature's own subtree isn't blamed on it.
    assert 'feature "std"' not in out.stderr


def test_the_chain_stops_where_the_next_feature_starts() -> None:
    lines = check.asked_for(ENABLED)
    assert lines[0] == 'serde_json feature "preserve_order"'
    assert all("agentconnect-core" not in line for line in lines)


def test_a_feature_of_another_name_is_not_it() -> None:
    tree = CLEAN.replace('feature "alloc"', 'feature "preserve_order_not"')
    assert check.asked_for(tree) == []


@pytest.mark.parametrize(("tree", "code"), [(CLEAN, 0), (ENABLED, 1)])
def test_it_runs_cargo_tree_when_given_no_file(tmp_path: Path, tree: str, code: int) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "cargo"
    (tmp_path / "out.txt").write_text(tree, encoding="utf-8")
    fake.write_text(
        f'#!/bin/sh\necho "$@" >"{tmp_path}/args"\ncat "{tmp_path}/out.txt"\n', encoding="utf-8"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    out = _run([], env)
    assert out.returncode == code, out.stderr
    args = (tmp_path / "args").read_text(encoding="utf-8")
    for word in ("tree", "features", "serde_json", "--workspace", "--target all", "--locked"):
        assert word in args


def test_a_failing_cargo_is_reported_not_passed(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "cargo"
    fake.write_text("#!/bin/sh\necho boom >&2\nexit 101\n", encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    out = _run([], {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"})
    assert out.returncode == 1
    assert "boom" in out.stderr
