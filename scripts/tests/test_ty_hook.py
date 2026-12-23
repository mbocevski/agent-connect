"""The commit hook's type check builds no binding (``scripts/hooks/ty-check.sh``),
and still checks against the stub of the checkout it runs in."""

from __future__ import annotations

import os
import subprocess
import sys
import tomllib
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "hooks" / "ty-check.sh"
STUB = "core-py/python/agentconnect_core"


def _tree(root: Path, stub: str) -> None:
    """A checkout with this repository's ty environment, a stub, and a file
    that uses what the change under check adds to the stub."""
    repo = tomllib.loads((ROOT / "pyproject.toml").read_text())
    extra = repo["tool"]["ty"]["environment"].get("extra-paths", [])
    (root / STUB).mkdir(parents=True, exist_ok=True)
    (root / STUB / "__init__.py").write_text("")
    (root / STUB / "_native.pyi").write_text(stub)
    (root / "use.py").write_text("from agentconnect_core._native import added\n\nadded()\n")
    (root / "pyproject.toml").write_text(
        f'[tool.ty.environment]\nextra-paths = {extra!r}\n[tool.ty.src]\ninclude = ["use.py"]\n'
    )


def _ty(root: Path, env: Path) -> int:
    args = ["-m", "ty", "check", "--project", str(root), "--python", str(env)]
    return subprocess.run(
        [sys.executable, *args], cwd=root, capture_output=True, check=False
    ).returncode


def test_the_checkouts_stub_is_checked_not_an_installed_one(tmp_path: Path) -> None:
    env = tmp_path / "env"
    venv.create(env)
    # An installed binding of an older checkout, without the new function.
    (site,) = env.glob("lib/python*/site-packages")
    (site / "agentconnect_core").mkdir()
    (site / "agentconnect_core" / "__init__.py").write_text("")
    (site / "agentconnect_core" / "_native.pyi").write_text("")
    tree = tmp_path / "tree"
    _tree(tree, "def added() -> None: ...\n")
    assert _ty(tree, env) == 0
    _tree(tree, "")
    assert _ty(tree, env) != 0


def _run(tmp_path: Path, sync_exit: int) -> tuple[int, list[str]]:
    calls = tmp_path / "calls"
    uv = tmp_path / "uv"
    uv.write_text(f'#!/bin/sh\necho "$@" >>"{calls}"\n[ "$1" != sync ] || exit {sync_exit}\n')
    uv.chmod(0o755)
    env = os.environ | {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    done = subprocess.run([str(SCRIPT)], cwd=ROOT, env=env, capture_output=True, check=False)
    return done.returncode, calls.read_text().splitlines()


def test_the_hook_installs_everything_but_the_binding(tmp_path: Path) -> None:
    code, calls = _run(tmp_path, 0)
    assert code == 0
    assert calls == [
        "sync --all-packages --frozen --inexact --no-install-package agentconnect-core",
        "run --no-sync ty check",
    ]
    assert "entry: scripts/hooks/ty-check.sh" in (ROOT / ".pre-commit-config.yaml").read_text()


def test_a_failed_sync_fails_the_hook(tmp_path: Path) -> None:
    code, calls = _run(tmp_path, 1)
    assert code != 0
    assert len(calls) == 1


def test_the_hook_leaves_an_installed_binding_for_the_next_sync_to_rebuild(tmp_path: Path) -> None:
    """A worktree that has the binding keeps it: nothing that skips the sync
    loses it, and the next sync still sees that its sources changed."""
    tree = tmp_path / "tree"
    binding = tree / "binding"
    (binding / "src" / "agentconnect_core").mkdir(parents=True)
    (binding / "src" / "agentconnect_core" / "__init__.py").write_text("")
    (binding / "input.txt").write_text("first")
    (binding / "pyproject.toml").write_text(
        '[project]\nname = "agentconnect-core"\nversion = "0"\nrequires-python = ">=3.12"\n'
        '[build-system]\nrequires = ["uv_build"]\nbuild-backend = "uv_build"\n'
        '[tool.uv]\ncache-keys = [{ file = "pyproject.toml" }, { file = "input.txt" }]\n'
    )
    (tree / "pyproject.toml").write_text(
        '[project]\nname = "tree"\nversion = "0"\nrequires-python = ">=3.12"\n'
        'dependencies = ["agentconnect-core"]\n'
        "[tool.uv.sources]\nagentconnect-core = { workspace = true }\n"
        '[tool.uv.workspace]\nmembers = ["binding"]\n'
    )
    # The caller's environment and its lock settings (CI freezes every lock).
    theirs = ("VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "UV_FROZEN", "UV_LOCKED")
    env = {k: v for k, v in os.environ.items() if k not in theirs} | {"UV_OFFLINE": "1"}

    def run(*args: str) -> None:
        subprocess.run(args, cwd=tree, env=env, capture_output=True, check=True)

    def built() -> str:
        pattern = ".venv/lib/python*/site-packages/agentconnect_core-*.dist-info/uv_cache.json"
        (record,) = tree.glob(pattern)
        return record.read_text()

    run("uv", "lock")
    run("uv", "sync", "--all-packages", "--frozen")
    first = built()
    (binding / "input.txt").write_text("changed")
    # uv records when the newest of these files changed. A file system that
    # keeps whole seconds (the RAM disk of the macOS runners) would give both
    # writes the same time.
    later = (binding / "pyproject.toml").stat().st_mtime + 5
    os.utime(binding / "input.txt", (later, later))
    run(str(SCRIPT))
    assert built() == first
    run("uv", "sync", "--all-packages", "--frozen")
    assert built() != first
