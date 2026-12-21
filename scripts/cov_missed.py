#!/usr/bin/env python3
"""List the source lines an lcov report says no test ran, by file.

The Rust coverage run of CI keeps its reports as the `coverage-rust-lcov`
artifact (`gh run download <run> -n coverage-rust-lcov`); this reads one the way
`scripts/cov_ratchet.py` does (each source line once, covered when any record
ran it), so what it lists is what the ratchet counts.

usage:
    cov_missed.py [--component NAME] [--root DIR] [--since REF] REPORT.lcov

`--component` (core, runtime, relay or directory) keeps the files of that
crate's directory under `--root` (the checkout, default this one). `--since REF`
keeps only the lines the checkout has changed or added since `REF` (`git diff
-U0`): what a branch adds that no test ran.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import cov_ratchet

ROOT = Path(__file__).resolve().parent.parent
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def missed_by_file(lcov: str, inside: str | None = None) -> dict[str, list[int]]:
    """The lines with no execution, by file, each file's lines in order."""
    counts, _ = cov_ratchet.source_lines(lcov, inside)
    out: dict[str, list[int]] = defaultdict(list)
    for (path, number), count in sorted(counts.items()):
        if count == 0:
            out[path].append(number)
    return dict(out)


def ranges(lines: list[int]) -> str:
    """`3,7-9`: the lines, with each run of consecutive ones as `first-last`."""
    spans: list[tuple[int, int]] = []
    for n in sorted(lines):
        if spans and n == spans[-1][1] + 1:
            spans[-1] = (spans[-1][0], n)
        else:
            spans.append((n, n))
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in spans)


def changed_lines(diff: str) -> dict[str, set[int]]:
    """The lines a `git diff -U0` adds or changes, by file (new numbering)."""
    out: dict[str, set[int]] = defaultdict(set)
    current: str | None = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            name = line[4:]
            current = name[2:] if name.startswith("b/") else None
        elif current is not None and (hunk := HUNK.match(line)):
            start, count = int(hunk[1]), int(hunk[2] if hunk[2] is not None else 1)
            out[current].update(range(start, start + count))
    return dict(out)


def changed_since(ref: str, root: Path) -> dict[str, set[int]]:
    if ref.startswith("-"):
        raise SystemExit(f"cov_missed: {ref!r} is not a revision")
    diff = subprocess.run(  # noqa: S603 - git, with a revision that can't be an option
        ["git", "-C", str(root), "diff", "-U0", "--no-color", "--no-ext-diff", ref, "--"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return {str(root / name): lines for name, lines in changed_lines(diff).items()}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("report", type=Path)
    parser.add_argument("--component", choices=sorted(cov_ratchet.CRATE_DIRS))
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--since", metavar="REF")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    inside = cov_ratchet.crate_dir(args.component, root) if args.component else None
    missed = missed_by_file(args.report.read_text(encoding="utf-8"), inside)
    if args.since:
        changed = changed_since(args.since, root)
        missed = {
            path: kept
            for path, lines in missed.items()
            if (kept := [n for n in lines if n in changed.get(path, set())])
        }
    total = sum(len(lines) for lines in missed.values())
    print(f"missed {total} lines in {len(missed)} files")
    for path, lines in sorted(missed.items(), key=lambda item: -len(item[1])):
        shown = path[len(f"{root}/") :] if path.startswith(f"{root}/") else path
        print(f"{len(lines):4d} {shown}: {ranges(lines)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
