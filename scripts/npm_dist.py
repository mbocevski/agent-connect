#!/usr/bin/env python3
"""Pack the npm package of a release into a directory. Never publishes.

The release workflow (.github/workflows/release.yml) calls it. The package is
`sdk/web`; until it exists, a dry run packs the private placeholder in
`packaging/npm-placeholder` instead, so the path is exercised, and a tag packs
nothing (there is nothing to publish).

usage: scripts/npm_dist.py <release-version> <out-dir> [--root DIR]

`<release-version>` is the release's version as the Python packages carry it
(`0.1.0a5`); npm's is semantic (`0.1.0-alpha.5`). PUBLISH=true in the
environment means a tag run. It writes `present`, `tag` (`next` for a
pre-release, else `latest`), `semver`, `name` and `tarball` to
$GITHUB_OUTPUT.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKAGE = "sdk/web"
PLACEHOLDER = "packaging/npm-placeholder"
RELEASE = re.compile(r"^(\d+\.\d+\.\d+)(?:(a|b|rc)(\d+))?$")
STAGE = {"a": "alpha", "b": "beta", "rc": "rc"}
# Older npm runs a directory's `prepare` script when packing it, even with
# --ignore-scripts (npm 10 does; 11 doesn't).
HONOURS_IGNORE_SCRIPTS = 11


def semver(version: str) -> str:
    """npm's form of a release version: ``0.1.0a5`` is ``0.1.0-alpha.5``."""
    match = RELEASE.match(version)
    if match is None:
        msg = f"not a release version: {version!r}"
        raise ValueError(msg)
    base, stage, number = match.groups()
    return str(base) if stage is None else f"{base}-{STAGE[stage]}.{number}"


def dist_tag(version: str) -> str:
    """Pre-releases never take ``latest`` (what a plain install gets)."""
    return "next" if "-" in semver(version) else "latest"


def _normalised(url: str) -> str:
    url = url.removeprefix("git+")
    return url.removesuffix("/").removesuffix(".git").lower()


def check(manifest: dict[str, object], want: str, repository: str | None) -> None:
    """The package a tag may publish: public, at the release's version, and
    naming this repository exactly (npm refuses a trusted publish otherwise)."""
    name = manifest.get("name")
    if not isinstance(name, str) or not name:
        msg = "package.json has no name"
        raise ValueError(msg)
    if manifest.get("private"):
        msg = f"{name} is marked private: npm would refuse to publish it"
        raise ValueError(msg)
    if manifest.get("version") != want:
        msg = f"{name} is at version {manifest.get('version')!r}, the release is {want!r}"
        raise ValueError(msg)
    if repository is not None and repository != "":
        field = manifest.get("repository")
        url = field.get("url") if isinstance(field, dict) else field
        expected = f"https://github.com/{repository}".lower()
        if not isinstance(url, str) or _normalised(url) != expected:
            msg = f"{name}'s repository.url is {url!r}; trusted publishing needs {expected}"
            raise ValueError(msg)


def _npm_major(source: Path) -> int:
    result = subprocess.run(
        ["npm", "--version"],  # noqa: S607 - npm from PATH
        cwd=source,
        check=True,
        capture_output=True,
        text=True,
    )
    return int(result.stdout.strip().split(".", 1)[0])


def pack(source: Path, out: Path) -> tuple[str, str]:
    """``npm pack`` ``source`` into ``out``, running none of its scripts.
    Returns the packed name and file. Refuses a package with a `prepare`
    script under an npm that would run it anyway."""
    manifest = json.loads((source / "package.json").read_text(encoding="utf-8"))
    if "prepare" in manifest.get("scripts", {}):
        major = _npm_major(source)
        if major < HONOURS_IGNORE_SCRIPTS:
            msg = (
                f"npm {major} runs a `prepare` script despite --ignore-scripts; "
                f"pack with npm {HONOURS_IGNORE_SCRIPTS} or later"
            )
            raise ValueError(msg)
    out.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(  # noqa: S603 - fixed command, our own paths
        ["npm", "pack", "--ignore-scripts", "--json", "--pack-destination", str(out.resolve())],  # noqa: S607
        cwd=source,
        check=True,
        capture_output=True,
        text=True,
    )
    packed = json.loads(result.stdout)[0]
    return str(packed["name"]), str(packed["filename"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("out", type=Path)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    publish = os.environ.get("PUBLISH") == "true"
    outputs = {"present": "false", "tag": "", "semver": "", "name": "", "tarball": ""}
    try:
        outputs["semver"] = semver(args.version)
        outputs["tag"] = dist_tag(args.version)
        manifest_path = args.root / PACKAGE / "package.json"
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            check(manifest, outputs["semver"], os.environ.get("GITHUB_REPOSITORY"))
            outputs["name"], outputs["tarball"] = pack(args.root / PACKAGE, args.out)
            outputs["present"] = "true"
        elif publish:
            print(f"npm_dist: no npm package ({PACKAGE}) yet; nothing to publish")
        else:
            with tempfile.TemporaryDirectory() as tmp:
                copy = Path(tmp) / "package"
                shutil.copytree(args.root / PLACEHOLDER, copy)
                path = copy / "package.json"
                manifest = json.loads(path.read_text(encoding="utf-8"))
                manifest["version"] = outputs["semver"]
                path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
                outputs["name"], outputs["tarball"] = pack(copy, args.out)
            print("npm_dist: dry run with the placeholder package")
    except (ValueError, subprocess.CalledProcessError, OSError) as e:
        detail = e.stderr if isinstance(e, subprocess.CalledProcessError) else e
        print(f"npm_dist: {detail}", file=sys.stderr)
        return 1
    for key, value in outputs.items():
        print(f"{key}={value}")
    path = os.environ.get("GITHUB_OUTPUT")
    if path is not None:
        with Path(path).open("a", encoding="utf-8") as f:
            f.writelines(f"{key}={value}\n" for key, value in outputs.items())
    return 0


if __name__ == "__main__":
    sys.exit(main())
