"""What builds a release restores and saves no cache, however its run was
started: a cache is written by other runs, and some actions turn theirs on by
default. Covers release.yml, repro.yml (which it calls, and which also runs on
its own) and the local actions they use."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = ("release.yml", "repro.yml")

#: Every action the release path may use, with the settings it needs, most of
#: them to keep it from caching. A new action fails here until its cache inputs have been read.
ACTIONS: dict[str, tuple[str, ...]] = {
    "actions/attest-build-provenance": (),
    "actions/checkout": (),
    "actions/download-artifact": (),
    "actions/setup-node": ("package-manager-cache: false",),
    # Caches packages only when `cache:` is set, which is refused below.
    "actions/setup-python": (),
    "actions/upload-artifact": (),
    "astral-sh/setup-uv": ("enable-cache: false",),
    "docker/build-push-action": (),
    "docker/login-action": (),
    "docker/setup-buildx-action": ("cache-binary: false",),
    "pypa/gh-action-pypi-publish": (),
    "sigstore/cosign-installer": (),
    "softprops/action-gh-release": (),
    # Has no cache. Without this it may fetch a tool that it has no digest for.
    "taiki-e/install-action": ("fallback: none",),
}
USES = re.compile(r"^(?P<indent> *)(?P<dash>- )?uses: +(?P<what>[^ #\n]+)", re.MULTILINE)


def _local(ref: str) -> Path:
    path = REPO / ref.removeprefix("./")
    return path if path.suffix == ".yml" else path / "action.yml"


def _files() -> list[Path]:
    """The two workflows and every local action or workflow they reach."""
    todo = [REPO / ".github" / "workflows" / name for name in WORKFLOWS]
    found: list[Path] = []
    while todo:
        path = todo.pop()
        if path in found:
            continue
        found.append(path)
        todo.extend(
            _local(m["what"])
            for m in USES.finditer(path.read_text(encoding="utf-8"))
            if m["what"].startswith("./")
        )
    return sorted(found)


def _step(text: str, match: re.Match[str]) -> str:
    """The step (or job) that has this ``uses:``: its lines from the list item
    that opens it to the next line indented less than its keys."""
    keys = len(match["indent"]) + len(match["dash"] or "")
    lines = text.splitlines()
    at = text.count("\n", 0, match.start())
    start = at
    while start and not lines[start].startswith(" " * (keys - 2) + "- "):
        if lines[start].strip() and len(lines[start]) - len(lines[start].lstrip()) < keys:
            break
        start -= 1
    end = at + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and len(line) - len(line.lstrip()) < keys:
            break
        end += 1
    return "\n".join(lines[start:end])


def _uses() -> list[tuple[str, str, str]]:
    out = []
    for path in _files():
        text = path.read_text(encoding="utf-8")
        for m in USES.finditer(text):
            if not m["what"].startswith("./"):
                where = f"{path.relative_to(REPO)}:{text.count(chr(10), 0, m.start()) + 1}"
                out.append((where, str(m["what"]).split("@")[0], _step(text, m)))
    return out


def test_the_release_path_is_what_this_test_covers() -> None:
    names = {str(p.relative_to(REPO)) for p in _files()}
    assert {".github/workflows/release.yml", ".github/workflows/repro.yml"} <= names
    assert ".github/actions/core-wheel-attempt/action.yml" in names
    assert [w for w, action, _ in _uses() if action == "astral-sh/setup-uv"]


@pytest.mark.parametrize(("where", "action", "step"), _uses(), ids=lambda v: v.split("\n")[0])
def test_every_action_on_the_release_path_keeps_its_cache_off(
    where: str, action: str, step: str
) -> None:
    assert action in ACTIONS, f"{where}: read {action}'s cache inputs, then add it to ACTIONS"
    lines = {line.strip() for line in step.splitlines()}
    for setting in ACTIONS[action]:
        assert setting in lines, f"{where}: {action} needs `{setting}`"
    assert not [line for line in lines if line.startswith("cache:")], where


@pytest.mark.parametrize("path", _files(), ids=lambda p: str(p.relative_to(REPO)))
def test_nothing_on_the_release_path_asks_for_a_cache(path: Path) -> None:
    code = "\n".join(
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    for banned in (
        "actions/cache",
        "rust-cache",
        "sccache",
        "cache-from",
        "cache-to",
        "type=gha",
        "enable-cache: true",
        "enable-cache: auto",
    ):
        assert banned not in code, banned
