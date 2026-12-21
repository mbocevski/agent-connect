"""The core-py package is rebuilt by `uv sync` when any crate it is built from changes.

uv decides whether a path package is stale from the `cache-keys` of its
pyproject.toml. A crate missing from them leaves the binding of an older
checkout installed after a change in that crate: the Python tests then run
against code the checkout no longer has. The crates are read from cargo, so a
new workspace dependency of core-py is caught here.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CORE_PY = ROOT / "core-py"

pytestmark = [
    pytest.mark.skipif(shutil.which("cargo") is None, reason="needs cargo"),
    pytest.mark.timeout(60),
]


def _workspace_dependencies() -> set[Path]:
    """The directories of the workspace crates core-py is built from: its own
    dependencies that live in this repository, and theirs in turn. Dev
    dependencies are not part of the extension."""
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    packages = {p["name"]: p for p in json.loads(out)["packages"]}
    seen: set[str] = set()
    todo = ["agentconnect-core-py"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        todo += [
            d["name"]
            for d in packages[name]["dependencies"]
            if d["kind"] != "dev" and d["name"] in packages
        ]
    return {Path(packages[name]["manifest_path"]).parent for name in seen}


def _cache_keys() -> set[str]:
    data = tomllib.loads((CORE_PY / "pyproject.toml").read_text(encoding="utf-8"))
    return {key["file"] for key in data["tool"]["uv"]["cache-keys"]}


def _relative(crate: Path) -> str:
    return crate.resolve().relative_to(CORE_PY.resolve()).as_posix() if crate != CORE_PY else "."


@pytest.mark.parametrize("crate", sorted(_workspace_dependencies()), ids=lambda p: p.name)
def test_every_crate_core_py_is_built_from_is_a_cache_key(crate: Path) -> None:
    keys = _cache_keys()
    base = "" if crate == CORE_PY else f"{Path('..') / crate.name}/"
    assert f"{base}Cargo.toml" in keys, f"{base}Cargo.toml is not a cache key of core-py"
    assert f"{base}src/**/*" in keys, (
        f"{base}src/**/* is not a cache key of core-py: files its sources include "
        "(`include_str!`) are not Rust, so `**/*.rs` would miss them"
    )
