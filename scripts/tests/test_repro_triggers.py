"""The reproducibility check skips pushes to main that change only documents,
and nothing else."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

REPO = Path(__file__).resolve().parents[2]
REPRO = REPO / ".github" / "workflows" / "repro.yml"


def _changes() -> ModuleType:
    spec = importlib.util.spec_from_file_location("changes", REPO / "scripts" / "changes.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["changes"] = module
    spec.loader.exec_module(module)
    return module


def _trigger(name: str) -> str:
    """The text of one trigger under `on:`."""
    on = REPRO.read_text(encoding="utf-8").split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    parts = re.split(r"^  ([a-z_]+):\n?", on, flags=re.M)
    return str(dict(zip(parts[1::2], parts[2::2], strict=True))[name])


def _ignored() -> list[str]:
    block = _trigger("push").split("paths-ignore:\n", 1)[1]
    return [str(p) for p in re.findall(r'^      - "([^"]+)"$', block, flags=re.M)]


def _matches(pattern: str, path: str) -> bool:
    """GitHub's filter for the two forms used here: `*` stops at a slash."""
    regex = re.escape(pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return re.fullmatch(regex, path) is not None


def _skipped(*paths: str) -> bool:
    return all(any(_matches(p, path) for p in _ignored()) for path in paths)


def test_a_push_of_documents_only_is_skipped() -> None:
    assert _skipped("docs/adr/011-x.md", "SPEC.md", "changelog.d/x.fixed.md", "styles/a/b.yml")


def test_a_push_that_touches_anything_else_runs() -> None:
    for path in (
        "core/src/lib.rs",
        "core/README.md",
        "daemon/README.md",
        "sdk/python/README.md",
        "Cargo.lock",
        "uv.lock",
        "rust-toolchain.toml",
        "web/static/invite.css",
        ".github/workflows/repro.yml",
        "LICENSE",
        "NOTICE",
    ):
        assert not _skipped("docs/groups.md", path), path


def test_nothing_ignored_can_reach_a_build() -> None:
    """Every ignored path is in the docs group, apart from the root README,
    which runs as a test and goes into no artifact."""
    changes = _changes()
    for path in ("docs/x.md", "styles/x.yml", "changelog.d/x.added.md", "TESTING.md"):
        assert _skipped(path), path
        assert changes.groups_of(path) == {"docs"}, path


def test_a_release_calls_the_check_whatever_changed() -> None:
    assert "paths" not in _trigger("workflow_call")
    release = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "uses: ./.github/workflows/repro.yml" in release
