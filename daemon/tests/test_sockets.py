"""Unix socket paths longer than the platform allows (macOS: 104 bytes)."""

from __future__ import annotations

import os
from pathlib import Path

from agentconnect.sockets import MAX_SOCKET_PATH, bind_path


def long_path(tmp_path: Path) -> Path:
    path = tmp_path / ("x" * 80) / ("y" * 40) / "agentconnectd.sock"
    assert len(os.fsencode(path)) > MAX_SOCKET_PATH
    return path


def test_a_short_path_is_used_as_is(tmp_path: Path) -> None:
    short = Path("/tmp/a.sock")  # noqa: S108 - only computed, never bound
    assert bind_path(short) == short


def test_a_long_path_maps_to_a_short_stable_one(tmp_path: Path) -> None:
    path = long_path(tmp_path)
    mapped = bind_path(path)
    assert mapped != path
    assert len(os.fsencode(mapped)) <= MAX_SOCKET_PATH
    assert bind_path(path) == mapped  # the CLI computes the same path
    assert bind_path(path.with_name("other.sock")) != mapped
    assert mapped.parent.name == f"agentconnect-{os.geteuid()}"


def test_a_symlinked_data_dir_maps_to_the_same_short_path(tmp_path: Path) -> None:
    real = tmp_path / ("r" * 90)
    real.mkdir()
    link = tmp_path / "link" / ("l" * 60)
    link.parent.mkdir()
    link.symlink_to(real)
    assert bind_path(link / ("s" * 20)) == bind_path(real / ("s" * 20))
