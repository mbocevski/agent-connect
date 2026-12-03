"""The rustup-init that installs Rust in the manylinux container is pinned by
version and sha256, and checked before it runs (scripts/install-rustup.sh)."""

from __future__ import annotations

import hashlib
import platform
import random
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "install-rustup.sh"
PINS = ROOT / "scripts" / "wheel-build-pins.txt"
TRIPLES = {
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
}
TRIPLE = TRIPLES.get((platform.system(), platform.machine()))
needs_a_pinned_platform = pytest.mark.skipif(TRIPLE is None, reason="no rustup-init pinned here")


def _pins(path: Path) -> dict[str, str]:
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            key, value = line.split()
            pins[key] = value
    return pins


def _release(tmp_path: Path, version: str) -> tuple[str, str, Path]:
    """A download root with a stand-in rustup-init that records that it ran;
    its base URL, the binary's sha256 and the marker file."""
    marker = tmp_path / "ran"
    binary = f"#!/bin/sh\necho \"$@\" > '{marker}'\n".encode()
    where = tmp_path / "site" / "rustup" / "archive" / version / str(TRIPLE)
    where.mkdir(parents=True)
    (where / "rustup-init").write_bytes(binary)
    return (tmp_path / "site").as_uri(), hashlib.sha256(binary).hexdigest(), marker


def _install(
    tmp_path: Path, base: str, version: str, sha: str | None
) -> subprocess.CompletedProcess[str]:
    pins = tmp_path / "pins.txt"
    lines = [f"rustup-version {version}"] + ([f"{TRIPLE} {sha}"] if sha is not None else [])
    pins.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return subprocess.run(
        [str(SCRIPT), str(pins)],
        env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "RUSTUP_BASE_URL": base},
        capture_output=True,
        text=True,
        check=False,
    )


@needs_a_pinned_platform
def test_a_rustup_init_that_matches_its_pin_is_run(tmp_path: Path) -> None:
    base, sha, marker = _release(tmp_path, "9.8.7")
    result = _install(tmp_path, base, "9.8.7", sha)
    assert result.returncode == 0, result.stderr
    assert sha in result.stdout
    # Run unattended, with the minimal profile and no toolchain of its own.
    args = marker.read_text(encoding="utf-8").split()
    assert args[:1] == ["-y"]
    assert "--default-toolchain" in args
    assert args[args.index("--default-toolchain") + 1] == "none"


@needs_a_pinned_platform
def test_a_rustup_init_that_doesnt_match_its_pin_is_refused_and_never_run(
    tmp_path: Path, rng: random.Random
) -> None:
    base, sha, marker = _release(tmp_path, "9.8.7")
    wrong = hashlib.sha256(rng.randbytes(32)).hexdigest()
    result = _install(tmp_path, base, "9.8.7", wrong)
    assert result.returncode != 0
    assert "sha256 mismatch" in result.stderr
    assert f"expected {wrong}" in result.stderr
    assert f"got {sha}" in result.stderr
    assert not marker.exists()  # never run


@needs_a_pinned_platform
def test_a_platform_without_a_pin_is_refused(tmp_path: Path) -> None:
    base, _, marker = _release(tmp_path, "9.8.7")
    result = _install(tmp_path, base, "9.8.7", None)
    assert result.returncode != 0
    assert f"no sha256 for {TRIPLE}" in result.stderr
    assert not marker.exists()


def test_the_pins_cover_both_container_architectures() -> None:
    pins = _pins(PINS)
    for triple in TRIPLES.values():
        assert re.fullmatch(r"[0-9a-f]{64}", pins[triple]), triple
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", pins["rustup-version"])


def test_the_manylinux_images_are_pinned_by_digest() -> None:
    pins = _pins(PINS)
    for arch in ("x86_64", "aarch64"):
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", pins[f"manylinux_2_28_{arch}"]), arch
