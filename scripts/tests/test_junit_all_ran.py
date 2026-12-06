"""Tests for scripts/junit_all_ran.py: a report passes only if every test ran."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "junit_all_ran.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("junit_all_ran", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


jar = _load()


def _report(tmp_path: Path, attributes: str, *, wrapped: bool = True) -> Path:
    suite = f'<testsuite name="pytest" {attributes}></testsuite>'
    text = f"<testsuites>{suite}</testsuites>" if wrapped else suite
    path = tmp_path / "report.xml"
    path.write_text(f'<?xml version="1.0" encoding="utf-8"?>{text}', encoding="utf-8")
    return path


@pytest.mark.parametrize("wrapped", [True, False])
def test_a_report_of_tests_that_all_ran_passes(tmp_path: Path, wrapped: bool) -> None:
    report = _report(tmp_path, 'tests="316" skipped="0" failures="0" errors="0"', wrapped=wrapped)
    assert jar.problems(report) == []
    assert jar.main([str(report)]) == 0


def test_a_report_of_skipped_tests_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """What a missing tool gave: every test skipped, and pytest content with it."""
    report = _report(tmp_path, 'tests="316" skipped="316" failures="0" errors="0"')
    assert jar.main([str(report)]) == 1
    assert "316 of 316 tests skipped" in capsys.readouterr().err


def test_one_skipped_test_is_enough(tmp_path: Path) -> None:
    report = _report(tmp_path, 'tests="316" skipped="1" failures="0" errors="0"')
    assert jar.problems(report) == ["1 of 316 tests skipped"]


def test_a_report_with_no_test_fails(tmp_path: Path) -> None:
    report = _report(tmp_path, 'tests="0" skipped="0" failures="0" errors="0"')
    assert jar.problems(report) == ["no test ran"]


@pytest.mark.parametrize(
    ("attributes", "said"),
    [
        ('tests="3" skipped="0" failures="2" errors="0"', "2 of 3 tests failed"),
        ('tests="3" skipped="0" failures="0" errors="1"', "1 of 3 tests had an error"),
    ],
)
def test_failures_and_errors_fail_too(tmp_path: Path, attributes: str, said: str) -> None:
    assert jar.problems(_report(tmp_path, attributes)) == [said]


def test_several_suites_are_added_up(tmp_path: Path) -> None:
    path = tmp_path / "report.xml"
    path.write_text(
        '<testsuites><testsuite tests="2" skipped="0" failures="0" errors="0"/>'
        '<testsuite tests="3" skipped="1" failures="0" errors="0"/></testsuites>',
        encoding="utf-8",
    )
    assert jar.problems(path) == ["1 of 5 tests skipped"]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not xml",
        "<testsuites></testsuites>",
        '<testsuite tests="many"/>',
        '<testsuite skipped="0"/>',
        '<testsuite tests="-3"/>',
    ],
    ids=["empty", "not-xml", "no-suite", "not-a-number", "no-count", "negative"],
)
def test_a_report_that_cant_be_trusted_fails(tmp_path: Path, text: str) -> None:
    path = tmp_path / "report.xml"
    path.write_text(text, encoding="utf-8")
    assert jar.problems(path)
    assert jar.main([str(path)]) == 1


def test_a_report_that_isnt_there_fails(tmp_path: Path) -> None:
    assert jar.main([str(tmp_path / "none.xml")]) == 1


def test_it_wants_one_argument() -> None:
    done = subprocess.run(
        [sys.executable, str(SCRIPT)], capture_output=True, text=True, check=False
    )
    assert done.returncode == 2
    assert "usage" in done.stderr


GOOD = 'tests="316" skipped="0" failures="0" errors="0"'


@pytest.mark.parametrize(
    ("attributes", "said"),
    [
        ('tests="316" failures="0" errors="0"', "has no count of skipped"),
        ('tests="316" skipped="0" errors="0"', "has no count of failures"),
        ('tests="316" skipped="0" failures="0"', "has no count of errors"),
        ('skipped="0" failures="0" errors="0"', "has no count of tests"),
        (GOOD + ' skipped="1"', "count of skipped more than once"),
        ('skipped="1" ' + GOOD, "count of skipped more than once"),
        (GOOD + " skipped='1'", "count of skipped more than once"),
        (GOOD.replace('skipped="0"', "skipped='1'"), "count of skipped is not a number in double"),
        (GOOD.replace('"316"', "'316'"), "count of tests is not a number in double"),
        (
            GOOD.replace('skipped="0"', 'skipped = "0"'),
            "count of skipped is not a number in double",
        ),
        (GOOD.replace('skipped="0"', 'skipped=""'), "count of skipped is not a number in double"),
        (
            GOOD.replace('skipped="0"', 'skipped="0x1"'),
            "count of skipped is not a number in double",
        ),
    ],
    ids=[
        "no-skipped",
        "no-failures",
        "no-errors",
        "no-tests",
        "skipped-twice",
        "skipped-twice-the-other-way",
        "skipped-twice-in-other-quotes",
        "skipped-in-single-quotes",
        "tests-in-single-quotes",
        "spaces-round-the-equals",
        "empty",
        "not-decimal",
    ],
)
def test_a_count_that_isnt_there_exactly_once_as_pytest_writes_it_fails(
    tmp_path: Path, attributes: str, said: str
) -> None:
    """Fail closed: a report that could hide a skip is not a report of a full run."""
    report = _report(tmp_path, attributes)
    found = jar.problems(report)
    assert len(found) == 1
    assert said in found[0]
    assert jar.main([str(report)]) == 1


def test_an_attribute_whose_name_only_ends_like_a_count_is_not_one(tmp_path: Path) -> None:
    report = _report(tmp_path, GOOD + ' xskipped="9" my-tests="9"')
    assert jar.problems(report) == []


def _real_report(tmp_path: Path, source: str) -> Path:
    """The report pytest writes for a test file with this source."""
    test = tmp_path / "test_one.py"
    test.write_text(source, encoding="utf-8")
    report = tmp_path / "real.xml"
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-c",
            "/dev/null",
            f"--junit-xml={report}",
            "--rootdir",
            str(tmp_path),
            str(test),
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return report


def test_what_pytest_itself_writes_passes(tmp_path: Path) -> None:
    """A real report, from a run of one passing test."""
    report = _real_report(tmp_path, "def test_it():\n    assert True\n")
    assert jar.problems(report) == []


def test_what_pytest_writes_for_a_skipped_test_fails(tmp_path: Path) -> None:
    source = "import pytest\n\n\n@pytest.mark.skip(reason='x')\ndef test_it():\n    pass\n"
    assert jar.problems(_real_report(tmp_path, source)) == ["1 of 1 tests skipped"]
