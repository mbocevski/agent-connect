#!/usr/bin/env python3
"""Fail a pull request that adds code no test ran.

The ratchet (`scripts/cov_ratchet.py`) compares a component's figure with a
baseline, so it lets each pull request spend a little of the margin. This looks
at what the pull request itself adds: of the lines it adds or changes in a
crate's code (test code left out), how many no test ran. It fails when MORE THAN
`MAX_UNCOVERED` of them are uncovered AND they are more than `MAX_SHARE` of the
lines it adds there that a test could run (the lines the lcov report knows). A
big pull request can't hide a gap in its share, and a small one isn't failed by
a line or two. The ratchet stays the backstop.

Test code is not counted: files under a crate's `tests/`, files named
`tests.rs` and those under a `tests/` directory, and everything after the first
`#[cfg(test)] mod` of a file (clippy's `items_after_test_module` keeps code from
following it).

usage:
    cov_diff.py --base REF [--root DIR] NAME=REPORT.lcov...

`--base REF` is what the pull request is measured against (`HEAD^1` on the merge
commit CI checks out). On failure it prints each uncovered line as `file:line`.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

import cov_missed
import cov_ratchet

#: More than this many uncovered lines, and more than `MAX_SHARE` of the lines the
#: pull request adds that a test could run, fails it.
MAX_UNCOVERED = 8
MAX_SHARE = 0.02

TEST_MODULE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")


def is_test_file(relative: str) -> bool:
    """A file that is test code as a whole: under `tests/`, or named `tests.rs`."""
    parts = relative.split("/")
    return "tests" in parts[:-1] or parts[-1] == "tests.rs"


def test_module_start(source: str) -> int | None:
    """The line of the first `#[cfg(test)]` attribute that opens a module, if any."""
    lines = source.splitlines()
    for number, line in enumerate(lines, 1):
        if line.strip() != "#[cfg(test)]":
            continue
        following = next((rest for rest in lines[number:] if not rest.strip().startswith("#[")), "")
        if TEST_MODULE.match(following):
            return number
    return None


def counted(changed: dict[str, set[int]], root: Path, crate: str) -> dict[str, set[int]]:
    """The changed lines of `crate`'s own code: no test files, nothing from the test
    module on. Keys are absolute paths, as the lcov report gives them."""
    out: dict[str, set[int]] = {}
    for relative, lines in changed.items():
        if not relative.startswith(f"{crate}/") or not relative.endswith(".rs"):
            continue
        if is_test_file(relative):
            continue
        path = root / relative
        if not path.is_file():
            continue
        start = test_module_start(path.read_text(encoding="utf-8"))
        kept = {n for n in lines if start is None or n < start}
        if kept:
            out[str(path)] = kept
    return out


def judge(
    lcov: str, changed: dict[str, set[int]], inside: str
) -> tuple[int, list[tuple[str, int]]]:
    """How many of the changed lines a test could run, and which of those no test ran."""
    counts, _ = cov_ratchet.source_lines(lcov, inside)
    runnable = 0
    uncovered: list[tuple[str, int]] = []
    for path, lines in sorted(changed.items()):
        for number in sorted(lines):
            count = counts.get((path, number))
            if count is None:
                continue
            runnable += 1
            if count == 0:
                uncovered.append((path, number))
    return runnable, uncovered


def fails(runnable: int, uncovered: int) -> bool:
    return uncovered > MAX_UNCOVERED and uncovered > MAX_SHARE * runnable


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base", required=True, metavar="REF")
    parser.add_argument("--root", type=Path, default=cov_missed.ROOT)
    parser.add_argument("reports", nargs="+", metavar="NAME=REPORT")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    changed = cov_missed.changed_since(args.base, root)
    # The lcov report names absolute paths; the diff names relative ones.
    relative = {
        path[len(f"{root}/") :]: lines
        for path, lines in changed.items()
        if path.startswith(f"{root}/")
    }
    failed = False
    for name, report in cov_ratchet.split_specs(args.reports):
        inside = cov_ratchet.crate_dir(name, root)
        if inside is None:
            print(f"cov_diff: {name}: not a Rust component", file=sys.stderr)
            return 2
        mine = counted(relative, root, name)
        runnable, uncovered = judge(report.read_text(encoding="utf-8"), mine, inside)
        share = 100 * len(uncovered) / runnable if runnable else 0.0
        verdict = "FAIL" if fails(runnable, len(uncovered)) else "ok"
        print(
            f"cov_diff: {verdict} {name}: {len(uncovered)} of the {runnable} lines this pull "
            f"request adds or changes that a test could run are uncovered ({share:.1f}%; "
            f"fails above {MAX_UNCOVERED} and {100 * MAX_SHARE:g}%)"
        )
        if verdict == "FAIL":
            failed = True
            by_file: dict[str, list[int]] = defaultdict(list)
            for path, number in uncovered:
                by_file[path[len(f"{root}/") :]].append(number)
            for path, numbers in by_file.items():
                for number in numbers:
                    print(f"  {path}:{number}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
