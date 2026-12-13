"""The relay and directory images share one runtime base, pinned by digest,
and the smoke test checks the built image is on it."""

import re
from pathlib import Path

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
