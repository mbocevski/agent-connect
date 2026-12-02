"""The maturin that builds the core wheel is pinned by version and sha256, and
checked before it is unpacked (scripts/install-maturin.sh)."""

from __future__ import annotations

import hashlib
import io
import platform
import random
import re
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "install-maturin.sh"
PINS = ROOT / "scripts" / "maturin-pins.txt"
TRIPLES = {
    ("Linux", "x86_64"): "x86_64-unknown-linux-musl",
    ("Linux", "aarch64"): "aarch64-unknown-linux-musl",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
    ("Darwin", "arm64"): "aarch64-apple-darwin",
}
TRIPLE = TRIPLES.get((platform.system(), platform.machine()))
needs_a_pinned_platform = pytest.mark.skipif(TRIPLE is None, reason="no maturin pinned here")


def _pins(path: Path) -> dict[str, str]:
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            key, value = line.split()
            pins[key] = value
    return pins


def _release(tmp_path: Path, version: str, says: str) -> tuple[str, str]:
    """A release directory with a stand-in maturin that reports ``says``;
    its base URL and the archive's sha256."""
    binary = f'#!/bin/sh\necho "maturin {says}"\n'.encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("maturin")
        info.size, info.mode = len(binary), 0o755
        tar.addfile(info, io.BytesIO(binary))
    assets = tmp_path / "releases" / f"v{version}"
    assets.mkdir(parents=True)
    (assets / f"maturin-{TRIPLE}.tar.gz").write_bytes(buf.getvalue())
    return (tmp_path / "releases").as_uri(), hashlib.sha256(buf.getvalue()).hexdigest()


def _install(
    tmp_path: Path, base: str, version: str, sha: str | None
) -> subprocess.CompletedProcess[str]:
    pins = tmp_path / "pins.txt"
    lines = [f"version {version}"] + ([f"{TRIPLE} {sha}"] if sha is not None else [])
    pins.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return subprocess.run(
        [str(SCRIPT), str(tmp_path / "bin"), str(pins)],
        env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "MATURIN_BASE_URL": base},
        capture_output=True,
        text=True,
        check=False,
    )


@needs_a_pinned_platform
def test_an_archive_that_matches_its_pin_is_installed(tmp_path: Path) -> None:
    base, sha = _release(tmp_path, "9.8.7", "9.8.7")
    result = _install(tmp_path, base, "9.8.7", sha)
    assert result.returncode == 0, result.stderr
    installed = tmp_path / "bin" / "maturin"
    assert installed.stat().st_mode & 0o111
    assert sha in result.stdout


@needs_a_pinned_platform
def test_an_archive_that_doesnt_match_its_pin_is_refused_with_both_hashes(
    tmp_path: Path, rng: random.Random
) -> None:
    base, sha = _release(tmp_path, "9.8.7", "9.8.7")
    wrong = hashlib.sha256(rng.randbytes(32)).hexdigest()
    result = _install(tmp_path, base, "9.8.7", wrong)
    assert result.returncode != 0
    assert "sha256 mismatch" in result.stderr
    assert f"expected {wrong}" in result.stderr
    assert f"got {sha}" in result.stderr
    assert not (tmp_path / "bin" / "maturin").exists()  # never unpacked


@needs_a_pinned_platform
def test_a_platform_without_a_pin_is_refused(tmp_path: Path) -> None:
    base, _ = _release(tmp_path, "9.8.7", "9.8.7")
    result = _install(tmp_path, base, "9.8.7", None)
    assert result.returncode != 0
    assert f"no sha256 for {TRIPLE}" in result.stderr
    assert not (tmp_path / "bin" / "maturin").exists()


@needs_a_pinned_platform
def test_a_binary_that_reports_another_version_is_refused(tmp_path: Path) -> None:
    base, sha = _release(tmp_path, "9.8.7", "9.8.8")
    result = _install(tmp_path, base, "9.8.7", sha)
    assert result.returncode != 0
    assert "reports" in result.stderr
    assert not (tmp_path / "bin" / "maturin").exists()


def _release_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def test_the_pins_cover_every_platform_the_wheel_is_built_on() -> None:
    pins = _pins(PINS)
    assert set(pins) == {"version", *TRIPLES.values()}
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", pins["version"])
    for triple in TRIPLES.values():
        assert re.fullmatch(r"[0-9a-f]{64}", pins[triple]), triple


def test_the_pinned_version_meets_core_pys_build_requirement() -> None:
    """A change to the requirement that the pin no longer meets fails here,
    so the version and its hashes move together, in one change."""
    text = (ROOT / "core-py" / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'requires = \["maturin>=([0-9.]+),<([0-9]+)"\]', text)
    assert m is not None, "core-py's maturin requirement changed shape: update this test"
    pinned = _release_tuple(_pins(PINS)["version"])
    assert _release_tuple(m.group(1)) <= pinned < (int(m.group(2)),)


def _workflow_lines() -> list[tuple[str, str]]:
    workflows = ROOT / ".github" / "workflows"
    return [
        (name, line.strip())
        for name in ("release.yml", "repro.yml")
        for line in (workflows / name).read_text(encoding="utf-8").splitlines()
        if not line.strip().startswith("#")
    ]


def test_the_release_builds_run_no_maturin_but_the_pinned_one() -> None:
    """The core wheel, its sdist and the wheel built from that sdist: no build
    may fetch maturin itself (a PEP 517 build of the core package resolves it
    from PyPI, unpinned), so scripts/maturin-pins.txt stays the only pin."""
    lines = _workflow_lines()
    for name, line in lines:
        where = f"{name}: {line}"
        if line.startswith("for ") and ".tar.gz" in line:
            # A loop that builds wheels from sdists with `uv build`.
            assert "agentconnect_core" not in line, where
        if "uv build" in line or "pip " in line:
            for named in ("agentconnect-core", "agentconnect_core", "maturin"):
                assert named not in line, where
        for call in re.findall(r"(\S*maturin)\s+(?:build|sdist|develop|publish|upload)\b", line):
            assert call == '"$bin/maturin"', where
        assert "PyO3/maturin" not in line, where
    for workflow in ("release.yml", "repro.yml"):
        installs = [line for name, line in lines if name == workflow]
        assert 'scripts/install-maturin.sh "$bin"' in installs, workflow
