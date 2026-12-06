#!/usr/bin/env python3
"""Fail if serde_json's `preserve_order` feature is on anywhere in the workspace.

usage: check_serde_json_order.py [cargo-tree-output-file]

Some of the runtime's output relies on `serde_json`'s maps being sorted (the
normal form of a body by `schemas`, the rows some stores write, a draft's text).
The `preserve_order` feature turns them into insertion-ordered maps, and Cargo
unifies features across the whole build: any crate in the graph that enables it,
a dependency included, would silently change that output in a release build.
Until the runtime sorts explicitly where the order matters, this check holds the
feature off.

It reads `cargo tree -e features -i serde_json --workspace --target all --locked`
(or that output from a file) and fails on a line that names the feature. The
tree names who asks for it, so the fix is to drop that dependency's feature.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

FEATURE = 'serde_json feature "preserve_order"'
COMMAND = [
    "cargo",
    "tree",
    "-e",
    "features",
    "-i",
    "serde_json",
    "--workspace",
    "--target",
    "all",
    "--locked",
]


def asked_for(tree: str) -> list[str]:
    """The lines of a `cargo tree` that turn the feature on, with their parents."""
    lines = tree.splitlines()
    found: list[str] = []
    for i, line in enumerate(lines):
        if FEATURE not in line:
            continue
        # The tree is inverted: what is listed under a node depends on it. Print the
        # chain up to the first line of the same or a shallower indent, i.e. the
        # path from the feature down to a workspace crate.
        found.append(line.strip("│├└─ \t") or line)
        depth = len(line) - len(line.lstrip("│├└─ "))
        for below in lines[i + 1 :]:
            below_depth = len(below) - len(below.lstrip("│├└─ "))
            if below_depth <= depth and below.strip():
                break
            found.append("    " + below.strip("│├└─ \t"))
    return found


def main(argv: list[str]) -> int:
    if len(argv) > 2:  # noqa: PLR2004 - the script and one file
        print(__doc__, file=sys.stderr)
        return 2
    if len(argv) == 2:  # noqa: PLR2004
        tree = Path(argv[1]).read_text(encoding="utf-8")
    else:
        run = subprocess.run(COMMAND, capture_output=True, text=True, check=False)  # noqa: S603
        if run.returncode:
            print(f"check_serde_json_order: cargo tree failed:\n{run.stderr}", file=sys.stderr)
            return 1
        tree = run.stdout
    found = asked_for(tree)
    if found:
        print(
            "check_serde_json_order: serde_json's `preserve_order` is enabled, and parts of "
            "the runtime rely on its maps being sorted (the schemas' normal form, some "
            "stores' rows, a draft's text): it would change what they write. Who asks for it:",
            file=sys.stderr,
        )
        print("\n".join(found), file=sys.stderr)
        return 1
    print("check_serde_json_order: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
