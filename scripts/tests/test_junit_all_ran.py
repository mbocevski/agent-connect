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
        '<testsuites><testsuite tests="2" skipped="0"/>'
        '<testsuite tests="3" skipped="1"/></testsuites>',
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
