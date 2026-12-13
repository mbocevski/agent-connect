"""The short directory the socket tests use follows TMPDIR when it is short."""

import os
from pathlib import Path

import pytest


@pytest.fixture
def long_tmpdir(monkeypatch: pytest.MonkeyPatch) -> str:
    # macOS: /var/folders/xx/yyyyyyyyyyyyyyyyyyyyyyyyyyyyyy/T
    long = "/var/folders/ab/" + "c" * 30 + "/T"
    monkeypatch.setattr("tempfile.gettempdir", lambda: long)
    return long


def test_the_directory_is_in_the_temporary_directory_when_that_is_short(
    short_tmp: Path,
) -> None:
    assert len(str(short_tmp / "a" / "b" / "hook.sock")) < 100


def test_a_long_temporary_directory_is_replaced_by_tmp(long_tmpdir: str, short_tmp: Path) -> None:
    assert not str(short_tmp).startswith(long_tmpdir)
    assert short_tmp.parent == Path("/tmp")  # noqa: S108 - only compared
    assert len(str(short_tmp / "a" / "b" / "hook.sock")) < 100


@pytest.fixture
def multibyte_tmpdir(monkeypatch: pytest.MonkeyPatch) -> str:
    # 29 characters, 49 bytes: over the limit in bytes only.
    multibyte = "/dev/shm/" + "é" * 20  # noqa: S108 - only a name, never made
    assert len(multibyte) <= 40 < len(os.fsencode(multibyte))
    monkeypatch.setattr("tempfile.gettempdir", lambda: multibyte)
    return multibyte


def test_the_length_is_counted_in_bytes(multibyte_tmpdir: str, short_tmp: Path) -> None:
    assert not str(short_tmp).startswith(multibyte_tmpdir)
    assert short_tmp.parent == Path("/tmp")  # noqa: S108 - only compared
