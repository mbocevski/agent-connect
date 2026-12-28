"""The aws-lc licence text we ship is the one of the aws-lc-sys we build.

A published crate never changes, so the text is tied to the crate's version:
the version is recorded beside the text, and a lock file that moves to
another aws-lc-sys fails here until the text is copied again and the version
recorded. Nothing here runs cargo: it takes a lock on the package cache that
other builds hold for minutes, which timed this test out in a busy run.
"""

import glob
import os
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
NOTICES = ROOT / "third-party-licences"
SHIPPED = NOTICES / "aws-lc-LICENSE"
RECORDED = NOTICES / "aws-lc-sys-version"
# maturin takes no `..` in its file patterns, so the wheel has its own copy.
WHEEL_COPY = ROOT / "core-py" / "third-party-licences" / "aws-lc-LICENSE"
LOCKS = ["Cargo.lock", "core/fuzz/Cargo.lock", "directory/fuzz/Cargo.lock", "relay/fuzz/Cargo.lock"]


def _locked_versions() -> dict[str, str]:
    found: dict[str, str] = {}
    for name in LOCKS:
        lock = tomllib.loads((ROOT / name).read_text(encoding="utf-8"))
        for pkg in lock.get("package", []):
            if pkg["name"] == "aws-lc-sys":
                found[name] = pkg["version"]
    return found


def test_every_lock_file_builds_the_aws_lc_sys_whose_licence_we_ship() -> None:
    recorded = RECORDED.read_text(encoding="utf-8").strip()
    versions = _locked_versions()
    assert versions, "no lock file has aws-lc-sys"
    assert set(versions.values()) == {recorded}, (
        f"{versions}: copy the new aws-lc-sys's aws-lc/LICENSE to "
        "third-party-licences/aws-lc-LICENSE and core-py/third-party-licences/, "
        "and record its version in third-party-licences/aws-lc-sys-version"
    )


def test_the_wheel_ships_the_same_text() -> None:
    assert WHEEL_COPY.read_text(encoding="utf-8") == SHIPPED.read_text(encoding="utf-8")


def _same_text(shipped: Path, crate: Path) -> bool:
    return shipped.read_text(encoding="utf-8") == crate.read_text(encoding="utf-8")


def _registry_licence() -> Path | None:
    version = RECORDED.read_text(encoding="utf-8").strip()
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    found = sorted(home.glob(f"registry/src/*/aws-lc-sys-{glob.escape(version)}/aws-lc/LICENSE"))
    return found[0] if found else None


def test_the_shipped_text_is_the_crates_when_the_crate_is_downloaded() -> None:
    """Read from the registry cache (no cargo): the copy is the crate's own file."""
    crate = _registry_licence()
    if crate is None:
        pytest.skip("aws-lc-sys is not in the cargo registry cache: nothing to compare with")
    assert _same_text(SHIPPED, crate)


def _registry_copies_by_listing() -> list[Path]:
    """The recorded version's crate directories, found by listing the cache
    and comparing names: no glob, so a wrong pattern in the lookup can't
    hide here."""
    version = RECORDED.read_text(encoding="utf-8").strip()
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    found: list[Path] = []
    for index in sorted((home / "registry" / "src").glob("*")):
        found.extend(
            entry / "aws-lc" / "LICENSE"
            for entry in sorted(index.iterdir())
            if entry.name == f"aws-lc-sys-{version}"
        )
    return found


def test_the_lookup_finds_the_crate_whenever_it_is_in_the_cache() -> None:
    """The skip above must mean "not downloaded", never "looked wrongly": a
    lookup that the cache can contradict fails here, where a skip would only
    be counted."""
    listed = _registry_copies_by_listing()
    found = _registry_licence()
    if not listed:
        assert found is None
        pytest.skip("aws-lc-sys is not in the cargo registry cache")
    assert found == listed[0]


def test_a_changed_licence_text_is_not_the_crates(tmp_path: Path) -> None:
    """The comparison can fail: a tampered copy differs from the original."""
    copy = tmp_path / "LICENSE"
    copy.write_text(SHIPPED.read_text(encoding="utf-8") + "an extra line\n", encoding="utf-8")
    assert not _same_text(copy, SHIPPED)
    assert _same_text(SHIPPED, SHIPPED)


def test_every_place_that_ships_a_binary_ships_the_licence() -> None:
    for component in ("relay", "directory"):
        image = (ROOT / component / "Dockerfile").read_text(encoding="utf-8")
        assert f"image-licences.sh agentconnect-{component} " in image
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "third-party-licences/aws-lc-LICENSE" in release
    core_py = (ROOT / "core-py" / "pyproject.toml").read_text(encoding="utf-8")
    assert "third-party-licences/*" in core_py
