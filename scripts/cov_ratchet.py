"""Coverage ratchet: fail if coverage drops more than a tolerance below baseline, or below a floor.

Reports are named `component=path`. Three shapes are understood:

* an lcov report (`*.lcov`, from `cargo llvm-cov report --lcov`): the Rust components. Each
  source line counts once, from the `DA` records, and is covered when any generic
  instantiation of the code around it ran it. Only the files inside the component's own
  directory of this checkout count (`core/` for `core`): what else a report holds, such as
  another worktree's sources that a shared target directory still has binaries of, registry
  crates or generated files, is left out and reported as a count, so it can never move the
  figure. (llvm-cov's own totals, `LF`/`LH` here and
  `totals.lines` in its JSON, count per function and per instantiation: a line in a
  closure counts twice and a line another instantiation ran can still count as missed.)
* cargo-llvm-cov (`--json`): line coverage from `data[0].totals.lines.percent`.
* coverage.py (`--cov-report=json`): `totals.percent_covered` (lines + branches).

Each Rust component has a floor (the lowest coverage allowed whatever the baseline says)
and its own tolerance below its baseline, set below. `--old NAME=JSON` prints the
per-function figure llvm-cov's JSON gives for the same run next to the new one, so the
two can be compared (reported for one release; it gates nothing).

usage:
    cov_ratchet.py check  [--baseline FILE] [--tolerance PP] [--root DIR]
                          [--old NAME=JSON]... NAME=REPORT...
    cov_ratchet.py update [--baseline FILE] [--root DIR] NAME=REPORT...

`check` only compares the components it is given. `update` rewrites just those
components in the baseline file and leaves the others untouched.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = ROOT / "coverage-baseline.json"
DEFAULT_TOLERANCE = 0.5
# How far below its baseline a component may fall, in percentage points. A Rust component
# counts each source line once, so one untested line moves its figure about twice as much
# as it did under the per-function count: the tolerances are tighter to keep the same
# strictness per untested line. The others use the default.
TOLERANCES = {"core": 0.35, "relay": 0.35, "directory": 0.35, "runtime": 0.25}
# The lowest coverage a Rust component may have whatever its baseline is. (Python's is
# pytest's `--cov-fail-under`.)
FLOORS = {"core": 90.0, "runtime": 90.0, "relay": 80.0, "directory": 80.0}
# The directory of the checkout a Rust component's sources are in.
CRATE_DIRS = {"core": "core", "runtime": "runtime", "relay": "relay", "directory": "directory"}


@dataclass(frozen=True)
class Reading:
    """What a report says: the percentage, and for an lcov report the lines it counted."""

    percent: float
    lines: int | None = None
    missed: int | None = None
    ignored: int = 0  # the lines of files outside the component's directory, left out


def source_lines(lcov: str, inside: str | None = None) -> tuple[dict[tuple[str, int], int], int]:
    """The execution count of each source line, `(file, line)` to the most any record gave it,
    and the number of lines left out. With `inside`, a directory (with its trailing slash),
    only the lines of files under it are counted."""
    counts: dict[tuple[str, int], int] = {}
    left_out: set[tuple[str, int]] = set()
    current = ""
    for raw in lcov.splitlines():
        line = raw.strip()
        if line.startswith("SF:"):
            current = line[3:]
        elif line.startswith("DA:"):
            number, _, rest = line[3:].partition(",")
            key = (current, int(number))
            if inside is not None and not current.startswith(inside):
                left_out.add(key)
                continue
            count = rest.partition(",")[0]
            counts[key] = max(counts.get(key, 0), int(count))
    return counts, len(left_out)


def lcov_reading(lcov: str, inside: str | None = None) -> Reading:
    """Coverage by source line: each line once, covered when any record ran it."""
    counts, ignored = source_lines(lcov, inside)
    total = len(counts)
    missed = sum(1 for count in counts.values() if count == 0)
    percent = 100.0 * (total - missed) / total if total else 100.0
    return Reading(percent, total, missed, ignored)


def crate_dir(name: str, root: Path) -> str | None:
    """The directory (with its trailing slash) a Rust component's lines are counted in."""
    where = CRATE_DIRS.get(name)
    return None if where is None else f"{root / where}/"


def read_report(report: Path, name: str = "", root: Path = ROOT) -> Reading:
    """Extract the headline coverage from a coverage report."""
    if report.suffix == ".lcov":
        return lcov_reading(report.read_text(encoding="utf-8"), crate_dir(name, root))
    return Reading(read_percent(report))


def read_percent(report: Path) -> float:
    """Extract the headline coverage percentage from a JSON coverage report."""
    data: Any = json.loads(report.read_text(encoding="utf-8"))
    if "data" in data:
        return float(data["data"][0]["totals"]["lines"]["percent"])
    return float(data["totals"]["percent_covered"])


def split_specs(specs: list[str]) -> list[tuple[str, Path]]:
    result: list[tuple[str, Path]] = []
    for spec in specs:
        name, sep, path = spec.partition("=")
        if not sep or not name or not path:
            msg = f"expected NAME=REPORT, got {spec!r}"
            raise ValueError(msg)
        result.append((name, Path(path)))
    return result


def parse_reports(specs: list[str], root: Path = ROOT) -> dict[str, float]:
    return {name: read_report(path, name, root).percent for name, path in split_specs(specs)}


def load_baseline(path: Path) -> dict[str, float]:
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    return {name: float(value) for name, value in data["components"].items()}


def tolerance_of(name: str, tolerance: float | Mapping[str, float]) -> float:
    if isinstance(tolerance, Mapping):
        return float(tolerance.get(name, DEFAULT_TOLERANCE))
    return float(tolerance)


def compare(
    current: dict[str, float],
    baseline: dict[str, float],
    tolerance: float | Mapping[str, float],
    floors: Mapping[str, float] | None = None,
) -> list[str]:
    """One message per component that fell beyond its tolerance or is under its floor."""
    problems: list[str] = []
    for name, value in sorted(current.items()):
        floor = (floors or {}).get(name)
        if floor is not None and value < floor:
            problems.append(f"{name}: {value:.2f}% is below the {floor:g}% floor")
        allowed = tolerance_of(name, tolerance)
        if name not in baseline:
            problems.append(f"{name}: no baseline (run `just cov-baseline`)")
        elif value < baseline[name] - allowed:
            problems.append(
                f"{name}: {value:.2f}% is more than {allowed:g}pp below baseline "
                f"{baseline[name]:.2f}%"
            )
    return problems


def write_baseline(path: Path, updates: dict[str, float]) -> None:
    components = load_baseline(path) if path.exists() else {}
    components.update({name: round(value, 2) for name, value in updates.items()})
    payload = {"components": dict(sorted(components.items()))}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("command", choices=["check", "update"])
    parser.add_argument("reports", nargs="+", metavar="NAME=REPORT")
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="the checkout whose crates' files an lcov report is counted in",
    )
    parser.add_argument(
        "--tolerance",
        type=float,
        default=None,
        help="one tolerance for every component, in place of each one's own",
    )
    parser.add_argument(
        "--old",
        action="append",
        default=[],
        metavar="NAME=JSON",
        help="llvm-cov's per-function figure for the same run, printed next to the new one",
    )
    args = parser.parse_args(argv)

    try:
        readings = {n: read_report(p, n, args.root) for n, p in split_specs(args.reports)}
        old = {n: read_percent(p) for n, p in split_specs(args.old)}
    except (ValueError, OSError, KeyError, IndexError, json.JSONDecodeError) as exc:
        print(f"cov_ratchet: cannot read reports: {exc!r}", file=sys.stderr)
        return 2
    for name, reading in sorted(readings.items()):
        if reading.lines == 0:
            where = CRATE_DIRS.get(name, name)
            print(
                f"cov_ratchet: {name}: no line of the report is in {where}/ of {args.root} "
                f"({reading.ignored} lines are elsewhere): wrong report, or a checkout reached "
                "by another path than the report names",
                file=sys.stderr,
            )
            return 2
    current = {name: r.percent for name, r in readings.items()}

    if args.command == "update":
        write_baseline(args.baseline, current)
        for name, value in sorted(current.items()):
            print(f"cov_ratchet: baseline {name} = {value:.2f}%")
        return 0

    try:
        baseline = load_baseline(args.baseline)
    except (OSError, KeyError, ValueError) as exc:
        print(f"cov_ratchet: cannot read baseline: {exc!r}", file=sys.stderr)
        return 2
    tolerance: float | Mapping[str, float] = (
        TOLERANCES if args.tolerance is None else float(args.tolerance)
    )
    for name, reading in sorted(readings.items()):
        base = baseline.get(name)
        shown = "none" if base is None else f"{base:.2f}%"
        counted = (
            ""
            if reading.lines is None
            else f" of {reading.lines} source lines, {reading.missed} missed"
            + (
                f" ({reading.ignored} lines outside {CRATE_DIRS.get(name, name)}/ left out)"
                if reading.ignored
                else ""
            )
        )
        was = "" if name not in old else f"; per-function figure, for comparison: {old[name]:.2f}%"
        print(
            f"cov_ratchet: {name} {reading.percent:.2f}%{counted} "
            f"(baseline {shown}, tolerance {tolerance_of(name, tolerance):g}pp{was})"
        )
    problems = compare(current, baseline, tolerance, FLOORS)
    for problem in problems:
        print(f"cov_ratchet: FAIL {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
