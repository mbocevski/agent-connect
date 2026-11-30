"""The walk over the directories above a path (SR-29) when a link on it leads
somewhere that isn't there."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agentconnect.isolation import IsolationError, check_parents

EUID = os.geteuid()


@pytest.fixture
def dangling(tmp_path: Path) -> tuple[Path, Path]:
    """A path through a link to a directory that doesn't exist, and that target."""
    base = Path(os.path.realpath(tmp_path))
    base.chmod(0o700)
    gone = base / "gone"
    (base / "link").symlink_to(gone)
    return base / "link" / "data" / "db", gone


def test_a_link_to_nothing_is_refused_and_names_what_is_missing(
    dangling: tuple[Path, Path],
) -> None:
    path, gone = dangling
    with pytest.raises(IsolationError) as e:
        check_parents(path, EUID)
    assert str(e.value) == f"{gone} is missing"


def test_a_link_to_nothing_passes_where_the_daemon_creates_the_rest(
    dangling: tuple[Path, Path],
) -> None:
    path, gone = dangling
    check_parents(path, EUID, missing_ok=True)
    assert not gone.exists()  # the walk only looks
