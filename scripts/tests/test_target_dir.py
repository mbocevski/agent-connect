"""Tests for scripts/target-dir.sh: where a checkout builds when no cargo
target directory is named."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "target-dir.sh"


def target_of(path: Path) -> str:
    return subprocess.run(
        [str(SCRIPT), str(path)], capture_output=True, text=True, check=True
    ).stdout.strip()


def test_it_names_a_directory_under_tmp_from_the_checkouts_name_and_path(tmp_path: Path) -> None:
    checkout = tmp_path / "ci-fix"
    checkout.mkdir()
    assert re.fullmatch(r"/tmp/ac-target/ci-fix-\d+", target_of(checkout))  # noqa: S108


def test_the_same_checkout_always_gets_the_same_directory(tmp_path: Path) -> None:
    checkout = tmp_path / "ci-fix"
    checkout.mkdir()
    assert target_of(checkout) == target_of(checkout)
    assert target_of(checkout) == target_of(tmp_path / "ci-fix" / ".." / "ci-fix")


def test_two_checkouts_with_one_name_get_two_directories(tmp_path: Path) -> None:
    first, second = tmp_path / "a" / "work", tmp_path / "b" / "work"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    assert target_of(first) != target_of(second)


def test_a_name_replaces_the_checkouts_own(tmp_path: Path) -> None:
    checkout = tmp_path / "repo"
    checkout.mkdir()
    named = subprocess.run(
        [str(SCRIPT), str(checkout), "train"], capture_output=True, text=True, check=True
    ).stdout.strip()
    own = target_of(checkout)
    assert named.startswith("/tmp/ac-target/train-")  # noqa: S108
    assert named.split("-")[-1] == own.split("-")[-1], "the same path, the same checksum"


def test_a_missing_checkout_is_an_error(tmp_path: Path) -> None:
    result = subprocess.run(
        [str(SCRIPT), str(tmp_path / "nope")], capture_output=True, text=True, check=False
    )
    assert result.returncode != 0


@pytest.mark.parametrize("args", [[]])
def test_it_needs_a_checkout(args: list[str]) -> None:
    result = subprocess.run([str(SCRIPT), *args], capture_output=True, text=True, check=False)
    assert result.returncode != 0
    assert "usage" in result.stderr
