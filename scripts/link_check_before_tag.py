#!/usr/bin/env python3
"""Let the nightly link check pass on a release commit before its tag exists.

usage: link_check_before_tag.py

A release commit's package READMEs and release notes link the repository at
``blob/vX.Y.Z/``, and the tag is pushed only after the commit has passed. While
``origin`` has no tag for the checkout's own version, this adds a remap to
``lychee.toml`` that reads those links from the checked-out files, so a missing
file or heading still fails. It changes nothing once the tag exists, and links
to other tags are never touched. The nightly ``links`` job runs it on its own
checkout; don't commit what it writes.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path.cwd()
REPOSITORY = "https://github.com/mbocevski/agent-connect"


def version() -> str:
    text = (ROOT / "daemon" / "pyproject.toml").read_text(encoding="utf-8")
    return str(tomllib.loads(text)["project"]["version"])


def tag_exists(tag: str) -> bool:
    """Whether ``origin`` has ``tag``. A failed query is an error, not a no."""
    out = subprocess.run(  # noqa: S603
        ["git", "ls-remote", "--tags", "origin", f"refs/tags/{tag}"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if out.returncode:
        msg = f"git ls-remote failed: {out.stderr.strip()}"
        raise RuntimeError(msg)
    return bool(out.stdout.strip())


def remap(tag: str) -> str:
    """The rule, in lychee's ``<pattern> <replacement>`` form."""
    prefix = re.escape(f"{REPOSITORY}/blob/{tag}/").replace(r"\-", "-")
    return f"^{prefix}(.*)$ {ROOT.as_uri()}/$1"


def main() -> int:
    tag = f"v{version()}"
    if tag_exists(tag):
        print(f"{tag} exists: links to it are checked on GitHub")
        return 0
    config = ROOT / "lychee.toml"
    text = config.read_text(encoding="utf-8")
    opening = "remap = ["
    if text.count(opening) != 1:
        print(f"error: lychee.toml has no single `{opening}`", file=sys.stderr)
        return 1
    # First, so that it is taken before the rule for every other ref.
    rule = json.dumps(remap(tag))
    config.write_text(text.replace(opening, f"{opening}\n    {rule},\n"), encoding="utf-8")
    print(f"{tag} doesn't exist yet: links to it are checked against the checkout")
    return 0


if __name__ == "__main__":
    sys.exit(main())
