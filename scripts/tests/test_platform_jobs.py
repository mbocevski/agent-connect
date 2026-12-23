"""The macOS tests of platform-tests.yml run as two jobs; together they have to
run everything `just test` does."""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = (REPO / ".github" / "workflows" / "platform-tests.yml").read_text(encoding="utf-8")


def _recipes_by_suite() -> dict[str, list[str]]:
    steps = re.findall(r"- if: matrix\.suite == '(\w+)'\n\s+run: just (.+)\n", WORKFLOW)
    return {suite: recipes.split() for suite, recipes in steps}


def _what_just_test_runs() -> list[str]:
    justfile = (REPO / "justfile").read_text(encoding="utf-8")
    found = re.search(r"^test: (.+)$", justfile, re.MULTILINE)
    assert found
    return str(found[1]).split()


def test_the_two_macos_suites_run_what_just_test_runs_each_part_once() -> None:
    by_suite = _recipes_by_suite()
    assert by_suite["all"] == ["test"]
    halves = by_suite["rust"] + by_suite["python"]
    assert sorted(halves) == sorted(_what_just_test_runs())


def test_every_matrix_job_has_a_suite_that_runs() -> None:
    jobs = re.findall(r'"name":"([\w-]+)","os":"[\w.-]+","suite":"(\w+)"', WORKFLOW)
    assert dict(jobs) == {
        "linux-arm64": "all",
        "macos-arm64-rust": "rust",
        "macos-arm64-python": "python",
    }
