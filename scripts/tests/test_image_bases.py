"""The relay and directory images share one runtime base, pinned by digest,
and the smoke test checks the built image is on it."""

import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BASE = re.compile(r"^(gcr\.io/distroless/[a-z0-9-]+):([a-z0-9-]+)@(sha256:[0-9a-f]{64})$")


def _final_base(component: str) -> str:
    bases = [
        line.split()[1]
        for line in (ROOT / component / "Dockerfile").read_text(encoding="utf-8").splitlines()
        if line.upper().startswith("FROM ")
    ]
    return bases[-1]


def test_the_images_share_one_base_pinned_by_digest() -> None:
    relay, directory = _final_base("relay"), _final_base("directory")
    assert relay == directory
    assert BASE.match(relay), f"{relay}: not a distroless image pinned by tag and digest"


def test_the_base_is_one_distroless_still_builds() -> None:
    """Distroless dropped its Debian 12 images in August 2026: they are never
    rebuilt, so a vulnerable libc6 in one stays."""
    match = BASE.match(_final_base("relay"))
    assert match is not None
    assert not match.group(1).endswith("-debian12")


def test_security_md_names_the_base_the_dockerfiles_use() -> None:
    match = BASE.match(_final_base("relay"))
    assert match is not None
    assert f"{match.group(1)}:{match.group(2)}" in (ROOT / "SECURITY.md").read_text(
        encoding="utf-8"
    )


def test_the_smoke_test_checks_the_built_image_is_on_that_base() -> None:
    smoke = (ROOT / "scripts" / "smoke-image.sh").read_text(encoding="utf-8")
    assert "check-image-base.sh" in smoke
    check = (ROOT / "scripts" / "check-image-base.sh").read_text(encoding="utf-8")
    assert "RootFS.Layers" in check
    assert "not pinned by digest" in check


def test_libgcc_s_is_copied_under_usr_lib() -> None:
    """The Debian 13 base has /lib as a symlink into /usr/lib, and a COPY of a
    `lib` directory onto it fails the build; usr/lib works on both bases."""
    for component in ("relay", "directory"):
        dockerfile = (ROOT / component / "Dockerfile").read_text(encoding="utf-8")
        assert 'd="usr/lib/$(gcc -dumpmachine)"' in dockerfile, component
        assert 'd="lib/' not in dockerfile, component


def _check(dockerfile: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    file = tmp_path / "Dockerfile"
    file.write_text(dockerfile, encoding="utf-8")
    env = {**os.environ, "AC_DOCKERFILE": str(file)}
    return subprocess.run(
        [str(ROOT / "scripts" / "check-image-base.sh"), "relay", "image:none"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


PINNED = "gcr.io/distroless/base-nossl-debian13:nonroot@sha256:" + "a" * 64


@pytest.mark.parametrize(
    "dockerfile",
    [
        "FROM rust:1 AS build\nFROM gcr.io/distroless/base-nossl-debian13:nonroot\n",  # a tag
        f"FROM {PINNED} AS base\nFROM rust:1\n",  # the pin is not the last stage's
        f"FROM {PINNED}\nFROM --platform=linux/amd64\n",  # a final FROM with only a flag
        f"FROM {PINNED}\nFROM\n",  # a final FROM with nothing
        "FROM --platform=linux/amd64 busybox\n",
    ],
)
def test_a_final_stage_not_pinned_by_digest_is_refused(dockerfile: str, tmp_path: Path) -> None:
    done = _check(dockerfile, tmp_path)
    assert done.returncode == 1
    assert "not pinned by digest" in done.stderr


def _rust_images(text: str) -> list[str]:
    """What each `FROM rust` line of a Dockerfile starts from."""
    lines = re.finditer(r"^FROM +(?:--\S+ +)*((?:\S*/)?rust[:@]\S+)", text, re.M | re.I)
    return [str(line[1]) for line in lines]


def test_every_dockerfile_builds_with_the_toolchain_files_version() -> None:
    """The images build with their own compiler, so a bump of one side alone
    would ship another compiler than the one CI tests with."""
    toolchain = (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
    channel = tomllib.loads(toolchain)["toolchain"]["channel"]
    pinned = re.compile(rf"rust:{re.escape(channel)}-bookworm@sha256:[0-9a-f]{{64}}")
    tracked = subprocess.run(
        ["git", "ls-files", "*Dockerfile*"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.split()
    found = {
        name: images
        for name in tracked
        if (images := _rust_images((ROOT / name).read_text(encoding="utf-8")))
    }
    assert set(found) >= {"demo/Dockerfile", "directory/Dockerfile", "relay/Dockerfile"}
    for name, images in found.items():
        for image in images:
            assert pinned.fullmatch(image), f"{name}: {image}, rust-toolchain.toml: {channel}"
    # One tag, one image: the three are built by the same compiler.
    assert len({image for images in found.values() for image in images}) == 1
