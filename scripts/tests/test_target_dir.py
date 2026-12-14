"""Tests for scripts/target-dir.sh: where a checkout builds when no cargo
target directory is named, and the checks of the root it builds under."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "target-dir.sh"
UID = os.getuid()


def run(
    parent: Path, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    full = {**os.environ, "AC_TARGET_PARENT": str(parent)} | (env or {})
    return subprocess.run(
        [str(SCRIPT), *args], capture_output=True, text=True, check=False, env=full
    )


@pytest.fixture
def parent(tmp_path: Path) -> Path:
    where = tmp_path / "tmp"
    where.mkdir()
    return where


def target_of(parent: Path, path: Path) -> str:
    result = run(parent, str(path))
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_it_names_a_directory_under_a_per_user_root(parent: Path, tmp_path: Path) -> None:
    checkout = tmp_path / "ci-fix"
    checkout.mkdir()
    got = target_of(parent, checkout)
    assert re.fullmatch(rf"{re.escape(str(parent))}/ac-target-{UID}/ci-fix-\d+", got), got


def test_the_root_is_made_private_when_missing(parent: Path, tmp_path: Path) -> None:
    checkout = tmp_path / "ci-fix"
    checkout.mkdir()
    target_of(parent, checkout)
    root = parent / f"ac-target-{UID}"
    assert root.is_dir()
    assert stat.S_IMODE(root.stat().st_mode) == 0o700


def test_the_same_checkout_always_gets_the_same_directory(parent: Path, tmp_path: Path) -> None:
    checkout = tmp_path / "ci-fix"
    checkout.mkdir()
    assert target_of(parent, checkout) == target_of(parent, checkout)
    assert target_of(parent, checkout) == target_of(parent, tmp_path / "ci-fix" / ".." / "ci-fix")


def test_two_checkouts_with_one_name_get_two_directories(parent: Path, tmp_path: Path) -> None:
    first, second = tmp_path / "a" / "work", tmp_path / "b" / "work"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    assert target_of(parent, first) != target_of(parent, second)


def test_a_name_replaces_the_checkouts_own(parent: Path, tmp_path: Path) -> None:
    checkout = tmp_path / "repo"
    checkout.mkdir()
    named = run(parent, str(checkout), "train").stdout.strip()
    own = target_of(parent, checkout)
    assert re.search(r"/train-\d+$", named), named
    assert named.rsplit("-", 1)[-1] == own.rsplit("-", 1)[-1], "the same path, the same checksum"


def test_a_missing_checkout_is_an_error(parent: Path, tmp_path: Path) -> None:
    assert run(parent, str(tmp_path / "nope")).returncode != 0


def test_it_needs_a_checkout(parent: Path) -> None:
    result = run(parent)
    assert result.returncode != 0
    assert "usage" in result.stderr


# -- a root that isn't safe is refused, and nothing is printed -------------------------


def refused(result: subprocess.CompletedProcess[str], why: str) -> None:
    assert result.returncode != 0
    assert result.stdout == ""
    assert "target-dir: refusing" in result.stderr
    assert why in result.stderr


def test_a_root_that_is_a_symbolic_link_is_refused(parent: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (parent / f"ac-target-{UID}").symlink_to(elsewhere)
    refused(run(parent, str(tmp_path)), "symbolic link")
    refused(run(parent, "--root"), "symbolic link")
    assert not any(elsewhere.iterdir())


def test_a_root_that_others_can_write_is_refused(parent: Path, tmp_path: Path) -> None:
    root = parent / f"ac-target-{UID}"
    root.mkdir()
    for mode in (0o770, 0o707, 0o777):
        root.chmod(mode)
        refused(run(parent, str(tmp_path)), f"mode is {mode:o}")
    root.chmod(0o755)
    assert run(parent, str(tmp_path)).returncode == 0, "readable by others is fine"


def test_a_root_that_is_a_file_is_refused(parent: Path, tmp_path: Path) -> None:
    (parent / f"ac-target-{UID}").write_text("", encoding="utf-8")
    refused(run(parent, str(tmp_path)), "not a directory")


def test_a_root_of_another_user_is_refused(parent: Path, tmp_path: Path) -> None:
    """Simulated: `id -u` says another user, whose root this user made."""
    other = UID + 1
    (parent / f"ac-target-{other}").mkdir(mode=0o700)
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "id").write_text(f"#!/bin/sh\necho {other}\n", encoding="utf-8")
    (fake / "id").chmod(0o755)
    env = {"PATH": f"{fake}{os.pathsep}{os.environ['PATH']}"}
    refused(run(parent, str(tmp_path), env=env), "not owned by you")


def test_no_create_makes_nothing_and_prints_nothing_for_a_missing_root(
    parent: Path, tmp_path: Path
) -> None:
    for args in (("--no-create", "--root"), ("--no-create", str(tmp_path))):
        result = run(parent, *args)
        assert result.returncode == 0, result.stderr
        assert result.stdout == ""
    assert not any(parent.iterdir())


def test_no_create_still_checks_a_root_that_is_there(parent: Path) -> None:
    root = parent / f"ac-target-{UID}"
    root.mkdir()
    root.chmod(0o777)
    refused(run(parent, "--no-create", "--root"), "mode is 777")
    root.chmod(0o700)
    assert run(parent, "--no-create", "--root").stdout.strip() == str(root)
