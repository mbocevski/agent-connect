"""Whether the config file is root's (ADR-007 Decision 1) where the platform has
no ``/proc``, and when the check itself can't be made. Standing rules count only
for a file that passes, so every doubt has to read as "no"."""

from __future__ import annotations

import errno
import fcntl
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agentconnect import config


@pytest.fixture
def opened(tmp_path: Path) -> Iterator[tuple[int, Path]]:
    path = tmp_path / "config.toml"
    path.write_text("", encoding="utf-8")
    fd = os.open(path, os.O_RDONLY)
    try:
        yield fd, Path(os.path.realpath(path))
    finally:
        os.close(fd)


def _without_proc(monkeypatch: pytest.MonkeyPatch) -> None:
    real = Path.is_dir

    def is_dir(self: Path, *args: Any, **kwargs: Any) -> bool:
        return False if str(self) == "/proc/self/fd" else real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "is_dir", is_dir)


def _all_roots(monkeypatch: pytest.MonkeyPatch) -> None:
    """The file and every directory above it read as root's and closed."""

    def closed(st: os.stat_result) -> os.stat_result:
        fields = list(st)
        fields[0] = st.st_mode & ~0o022
        fields[4] = config.ROOT_UID
        return os.stat_result(fields)

    real_fstat, real_lstat = os.fstat, os.lstat
    monkeypatch.setattr(config, "_fstat", lambda fd: closed(real_fstat(fd)))
    monkeypatch.setattr(config, "_lstat", lambda path: closed(real_lstat(path)))


def test_without_proc_the_kernel_is_asked_for_the_path(
    opened: tuple[int, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    fd, path = opened
    asked: list[tuple[int, int]] = []

    def answer(got: int, command: int, buffer: bytes) -> bytes:
        asked.append((got, command))
        name = str(path).encode()
        return name + b"\0" * (len(buffer) - len(name))

    _without_proc(monkeypatch)
    monkeypatch.setattr(fcntl, "F_GETPATH", 50, raising=False)
    monkeypatch.setattr(fcntl, "fcntl", answer)
    assert config._fd_path(fd) == str(path)
    assert asked == [(fd, 50)]


def test_a_platform_that_cant_name_an_open_file_never_counts_it_as_roots(
    opened: tuple[int, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    fd, _ = opened
    _all_roots(monkeypatch)
    assert config._root_owned(fd)  # so far only the missing path can refuse it
    _without_proc(monkeypatch)
    monkeypatch.delattr(fcntl, "F_GETPATH", raising=False)
    assert config._fd_path(fd) is None
    assert not config._root_owned(fd)


def test_an_error_naming_the_file_never_counts_it_as_roots(
    opened: tuple[int, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    fd, _ = opened
    _all_roots(monkeypatch)

    def refuse(*_: object) -> str:
        raise OSError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(os, "readlink", refuse)
    monkeypatch.setattr(fcntl, "fcntl", refuse)
    assert config._fd_path(fd) is None
    assert not config._root_owned(fd)


def test_a_directory_that_cant_be_checked_never_counts_as_roots(
    opened: tuple[int, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    fd, path = opened
    _all_roots(monkeypatch)
    closed = config._lstat

    def lstat(p: Any) -> os.stat_result:
        if Path(p) == path.parent:
            raise OSError(errno.EACCES, "Permission denied")
        return closed(p)

    monkeypatch.setattr(config, "_lstat", lstat)
    assert stat.S_ISREG(os.fstat(fd).st_mode)
    assert not config._root_owned(fd)
