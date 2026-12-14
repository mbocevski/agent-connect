"""The cheaper Cargo profiles are for builds that are only tested."""

from __future__ import annotations

import re
from pathlib import Path

GITHUB = Path(__file__).resolve().parents[2] / ".github"
USE = "uses: ./.github/actions/test-build-profile"


def _jobs(name: str) -> dict[str, str]:
    body = (GITHUB / "workflows" / name).read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z][a-z-]*):\n", body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def test_the_jobs_that_only_test_what_they_build_use_them_and_no_others_do() -> None:
    using = {
        (path.name, job)
        for path in (GITHUB / "workflows").glob("*.yml")
        for job, body in _jobs(path.name).items()
        if USE in body
    }
    assert using == {
        ("ci.yml", "lint"),
        ("ci.yml", "python"),
        ("ci.yml", "integration"),
        ("platform-tests.yml", "test"),
        ("platform-tests.yml", "keyring"),
    }
    others = [p for p in (GITHUB / "actions").glob("*/action.yml") if USE in p.read_text("utf-8")]
    assert others == []


def test_they_are_set_before_the_rust_cache_which_keys_on_them() -> None:
    for name, job in (
        ("ci.yml", "lint"),
        ("ci.yml", "python"),
        ("platform-tests.yml", "test"),
        ("platform-tests.yml", "keyring"),
    ):
        body = _jobs(name)[job]
        assert body.index(USE) < body.index("uses: Swatinem/rust-cache@"), job


def test_no_workflow_sets_the_release_profile_by_itself() -> None:
    for path in (GITHUB / "workflows").glob("*.yml"):
        assert "CARGO_PROFILE_RELEASE" not in path.read_text(encoding="utf-8"), path.name
