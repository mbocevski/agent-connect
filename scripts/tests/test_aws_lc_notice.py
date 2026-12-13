"""The aws-lc licence text we ship is the one of the aws-lc-sys we build."""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHIPPED = ROOT / "third-party-licences" / "aws-lc-LICENSE"
# maturin takes no `..` in its file patterns, so the wheel has its own copy.
WHEEL_COPY = ROOT / "core-py" / "third-party-licences" / "aws-lc-LICENSE"


def _crate_licence() -> Path:
    meta = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version=1", "--locked", "--offline"],
            cwd=ROOT,
        )
    )
    (pkg,) = (p for p in meta["packages"] if p["name"] == "aws-lc-sys")
    return Path(pkg["manifest_path"]).parent / "aws-lc" / "LICENSE"


def test_the_shipped_aws_lc_licence_is_the_crates() -> None:
    """A new aws-lc-sys whose licence text changed needs the file updated."""
    assert SHIPPED.read_text(encoding="utf-8") == _crate_licence().read_text(encoding="utf-8"), (
        "copy aws-lc-sys's aws-lc/LICENSE to third-party-licences/aws-lc-LICENSE"
    )


def test_every_place_that_ships_a_binary_ships_the_licence() -> None:
    directory = (ROOT / "directory" / "Dockerfile").read_text(encoding="utf-8")
    assert "third-party-licences/" in directory
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "third-party-licences/aws-lc-LICENSE" in release
    core_py = (ROOT / "core-py" / "pyproject.toml").read_text(encoding="utf-8")
    assert "third-party-licences/*" in core_py
