#!/usr/bin/env python3
"""Fail if an agentconnect-core wheel contains a test-only hook.

The core's ``test-hooks`` cargo feature adds bindings that only tests may use
(the unchecked and seeded variants of the core's calls, a test node's seed,
clock and inbox read, the node's drop gate, the directory the extension was
built from, which a release wheel must not carry as it names the builder's home
directory), and the switch that writes a node's log records to stderr. Their
names, and the strings only that build carries, are in
``scripts/wheel-test-hooks.txt``, one per line in byte order, so that adding one
touches no line of this script (whose lines the release build's allow-list
holds) and two pull requests that add different ones don't conflict. Release and
reproducible builds leave the feature off; this checks the built extension,
which names every binding it exports and every string it reads.

usage: scripts/check_wheel_hooks.py WHEEL [WHEEL ...]
"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

#: The names and strings a release wheel must not hold.
HOOKS_FILE = Path(__file__).resolve().with_name("wheel-test-hooks.txt")


def listed_hooks(path: Path = HOOKS_FILE) -> list[bytes]:
    """The names in ``path``: every line that is not blank or a ``#`` comment."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip().encode() for line in lines if line.strip() and not line.startswith("#")]


def hooks_in(wheel: Path, hooks: list[bytes] | None = None) -> list[str]:
    """The test-only hooks the wheel's native extension exports: the names and
    strings of ``hooks`` (``listed_hooks()`` unless given)."""
    hooks = listed_hooks() if hooks is None else hooks
    found: list[str] = []
    with zipfile.ZipFile(wheel) as z:
        for name in z.namelist():
            if "_native" not in name or not name.endswith((".so", ".pyd", ".dylib")):
                continue
            data = z.read(name)
            found += [h.decode() for h in hooks if h in data]
    return found


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    bad = 0
    for arg in argv:
        found = hooks_in(Path(arg))
        if found:
            print(f"{arg}: has test-only hooks: {', '.join(found)}", file=sys.stderr)
            bad += 1
        else:
            print(f"{arg}: no test-only hooks")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
