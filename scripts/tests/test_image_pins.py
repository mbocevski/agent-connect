"""Every image our Dockerfiles and compose files take from a registry is pinned by
digest: CI pulls Docker Hub through a mirror, which a tag would have to trust."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
IMAGE = re.compile(r"^\s*image:\s*[\"']?([^\"'\s#]+)")


def _tracked(*patterns: str) -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", *patterns], cwd=ROOT, check=True, capture_output=True
    ).stdout.decode()
    return [ROOT / name for name in out.split("\0") if name]


def test_every_base_image_of_a_dockerfile_has_a_digest() -> None:
    files = _tracked("*Dockerfile*")
    assert files
    unpinned = []
    for path in files:
        stages: set[str] = set()
        for line in path.read_text(encoding="utf-8").splitlines():
            if match := FROM.match(line):
                image, stage = match.groups()
                if image not in stages and image != "scratch" and not DIGEST.search(image):
                    unpinned.append(f"{path.relative_to(ROOT)}: {image}")
                if stage:
                    stages.add(stage)
    assert unpinned == []


def test_every_image_a_compose_file_pulls_has_a_digest() -> None:
    files = _tracked("*compose*.yaml", "*compose*.yml")
    assert files
    unpinned = []
    for path in files:
        for line in path.read_text(encoding="utf-8").splitlines():
            match = IMAGE.match(line)
            # `:dev` is what the justfile builds here, never pulled.
            if match and not (match[1].endswith(":dev") or DIGEST.search(match[1])):
                unpinned.append(f"{path.relative_to(ROOT)}: {match[1]}")
    assert unpinned == []


def test_buildkit_is_pinned_the_same_wherever_the_release_builds_with_it() -> None:
    release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    pins = re.findall(r"driver-opts: image=(\S+)", release)
    assert len(pins) == release.count("uses: docker/setup-buildx-action@")
    assert len(set(pins)) == 1, pins
    assert DIGEST.search(pins[0]), pins


def test_no_dockerfile_names_a_rust_toolchain_of_its_own() -> None:
    """The image tag says which compiler builds, and Dependabot moves it; a
    number beside it stays behind and makes the build download another."""
    for path in _tracked("*Dockerfile*"):
        for value in re.findall(r"RUSTUP_TOOLCHAIN=(\S+)", path.read_text(encoding="utf-8")):
            assert value == "${RUST_VERSION}", f"{path.relative_to(ROOT)}: {value}"
