"""Fail unless a JUnit report shows tests that all ran.

A job whose tests were all skipped exits 0: pytest counts a skip as no failure.
Where a job exists to run certain tests, that is the one outcome it must not
pass for. This reads the report pytest wrote (`--junit-xml`) and fails when it
has no test, or any that was skipped, failed or errored. It fails closed: a
report it can't read exactly, with a count missing, given twice or not written
as pytest writes it, is a failure too.

usage: junit_all_ran.py <report.xml>
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

# pytest's report has one `testsuite` element whose attributes hold the counts.
# They are read as text: nothing else of the report is needed, and no XML parser
# is pointed at a file.
SUITE = re.compile(r"<testsuite\b([^>]*)>")
COUNTS = ("tests", "skipped", "failures", "errors")


def _count(attributes: str, key: str) -> int | str:
    """The count pytest wrote for `key`, or why there isn't exactly one to read."""
    # Any spelling of the attribute, to notice one given twice or in other quotes.
    given = re.findall(rf"(?<![\w-]){key}\s*=", attributes)
    if not given:
        return f"a test suite of the report has no count of {key}"
    if len(given) > 1:
        return f"a test suite of the report gives its count of {key} more than once"
    exact = re.search(rf'(?<![\w-]){key}="(\d+)"', attributes)
    if exact is None:
        return f"the report's count of {key} is not a number in double quotes"
    return int(exact.group(1))


def problems(report: Path) -> list[str]:
    """Why the report doesn't show a run of every test (empty when it does)."""
    try:
        text = report.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        return [f"the report can't be read: {error}"]
    suites = SUITE.findall(text)
    if not suites:
        return ["the report has no test suite"]
    counts: Counter[str] = Counter()
    for attributes in suites:
        for key in COUNTS:
            count = _count(attributes, key)
            if isinstance(count, str):
                return [count]
            counts[key] += count
    found: list[str] = []
    if counts["tests"] == 0:
        found.append("no test ran")
    for key, what in (("skipped", "skipped"), ("failures", "failed"), ("errors", "had an error")):
        if counts[key]:
            found.append(f"{counts[key]} of {counts['tests']} tests {what}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: junit_all_ran.py <report.xml>", file=sys.stderr)
        return 2
    found = problems(Path(argv[0]))
    for line in found:
        print(f"junit_all_ran: {line}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
