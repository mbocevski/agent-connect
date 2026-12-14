import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "cov_ratchet", Path(__file__).resolve().parents[1] / "cov_ratchet.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["cov_ratchet"] = module
    spec.loader.exec_module(module)
    return module


cov_ratchet = _load()


def _llvm(path: Path, percent: float) -> str:
    path.write_text(json.dumps({"data": [{"totals": {"lines": {"percent": percent}}}]}))
    return str(path)


def _pycov(path: Path, percent: float) -> str:
    path.write_text(json.dumps({"totals": {"percent_covered": percent}}))
    return str(path)


def _baseline(path: Path, **components: float) -> str:
    path.write_text(json.dumps({"components": components}))
    return str(path)


def test_reads_both_report_shapes(tmp_path: Path) -> None:
    assert cov_ratchet.read_percent(Path(_llvm(tmp_path / "a.json", 91.5))) == 91.5
    assert cov_ratchet.read_percent(Path(_pycov(tmp_path / "b.json", 88.25))) == 88.25


def test_within_tolerance_passes() -> None:
    assert cov_ratchet.compare({"core": 96.6}, {"core": 97.0}, 0.5) == []
    assert cov_ratchet.compare({"core": 99.0}, {"core": 97.0}, 0.5) == []


def test_drop_beyond_tolerance_fails() -> None:
    problems = cov_ratchet.compare({"core": 96.4}, {"core": 97.0}, 0.5)
    assert len(problems) == 1
    assert "core" in problems[0]


def test_missing_baseline_fails() -> None:
    assert "no baseline" in cov_ratchet.compare({"relay": 80.0}, {}, 0.5)[0]


def test_check_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = _baseline(tmp_path / "base.json", core=97.0, python=90.0)
    ok = [_llvm(tmp_path / "c.json", 97.2), _pycov(tmp_path / "p.json", 89.6)]
    args = ["check", "--baseline", base, f"core={ok[0]}", f"python={ok[1]}"]
    assert cov_ratchet.main(args) == 0
    capsys.readouterr()

    low = _llvm(tmp_path / "low.json", 90.0)
    assert cov_ratchet.main(["check", "--baseline", base, f"core={low}"]) == 1
    assert "FAIL core" in capsys.readouterr().err


def test_check_only_compares_given_components(tmp_path: Path) -> None:
    base = _baseline(tmp_path / "base.json", core=97.0, python=90.0)
    report = _llvm(tmp_path / "c.json", 97.0)
    assert cov_ratchet.main(["check", "--baseline", base, f"core={report}"]) == 0


def test_update_merges_into_baseline(tmp_path: Path) -> None:
    base = Path(_baseline(tmp_path / "base.json", core=97.0, python=90.0))
    report = _llvm(tmp_path / "c.json", 98.123)
    assert cov_ratchet.main(["update", "--baseline", str(base), f"core={report}"]) == 0
    assert json.loads(base.read_text()) == {"components": {"core": 98.12, "python": 90.0}}
    assert base.read_text().endswith("\n")


def test_update_creates_missing_baseline(tmp_path: Path) -> None:
    base = tmp_path / "new.json"
    cov_ratchet.main(["update", "--baseline", str(base), f"relay={_llvm(tmp_path / 'r.json', 80)}"])
    assert json.loads(base.read_text()) == {"components": {"relay": 80.0}}


def test_bad_inputs_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = _baseline(tmp_path / "base.json", core=97.0)
    assert cov_ratchet.main(["check", "--baseline", base, "oops"]) == 2
    assert cov_ratchet.main(["check", "--baseline", base, f"core={tmp_path / 'none.json'}"]) == 2
    report = _llvm(tmp_path / "c.json", 97.0)
    assert (
        cov_ratchet.main(["check", "--baseline", str(tmp_path / "gone.json"), f"core={report}"])
        == 2
    )
    assert "cannot read" in capsys.readouterr().err


# -- Rust components: each source line once, a floor, a tolerance of their own ---------------

# A generic function with two instantiations: each runs a line the other doesn't, so the
# per-function maximum would count one of them as missed. LF and LH carry that figure, and
# are not read.
ROOT = "/checkout"  # the checkout the reports are counted in (`--root`)

LCOV = f"""\
SF:{ROOT}/core/src/a.rs
DA:1,5
DA:2,0
DA:2,3
DA:3,0
DA:4,7
LF:99
LH:1
end_of_record
SF:{ROOT}/core/src/b.rs
DA:1,0
DA:2,2
LF:99
LH:1
end_of_record
"""


def _lcov(path: Path, text: str = LCOV) -> str:
    path.write_text(text, encoding="utf-8")
    return str(path)


def _covered_lines(covered: int, total: int, crate: str = "runtime") -> str:
    """An lcov report of one file of `crate`: `covered` of `total` lines ran."""
    rows = [f"DA:{n},{1 if n <= covered else 0}" for n in range(1, total + 1)]
    return f"SF:{ROOT}/{crate}/src/x.rs\n" + "\n".join(rows) + "\nend_of_record\n"


def test_a_line_is_covered_when_any_record_ran_it() -> None:
    counts, ignored = cov_ratchet.source_lines(LCOV)
    assert counts[(f"{ROOT}/core/src/a.rs", 2)] == 3
    assert counts[(f"{ROOT}/core/src/a.rs", 3)] == 0
    assert (len(counts), ignored) == (6, 0)


def test_the_percentage_counts_each_source_line_once_and_ignores_lf_and_lh() -> None:
    reading = cov_ratchet.lcov_reading(LCOV)
    assert (reading.lines, reading.missed) == (6, 2)
    assert reading.percent == pytest.approx(100 * 4 / 6)


def test_the_same_line_in_two_files_is_two_lines() -> None:
    reading = cov_ratchet.lcov_reading("SF:a\nDA:1,1\nend_of_record\nSF:b\nDA:1,0\n")
    assert (reading.lines, reading.missed, reading.percent) == (2, 1, 50.0)


def test_a_report_with_no_lines_is_whole() -> None:
    assert cov_ratchet.lcov_reading("").percent == 100.0


def test_an_lcov_report_is_read_by_its_extension(tmp_path: Path) -> None:
    reading = cov_ratchet.read_report(Path(_lcov(tmp_path / "core.lcov")), "core", Path(ROOT))
    assert reading.percent == pytest.approx(100 * 4 / 6)
    assert cov_ratchet.read_report(Path(_llvm(tmp_path / "core.json", 91.5))).lines is None


def test_each_rust_component_has_its_own_tolerance_and_a_floor() -> None:
    assert cov_ratchet.TOLERANCES == {
        "core": 0.35,
        "relay": 0.35,
        "directory": 0.35,
        "runtime": 0.25,
    }
    assert cov_ratchet.FLOORS == {"core": 90.0, "runtime": 90.0, "relay": 80.0, "directory": 80.0}
    assert cov_ratchet.DEFAULT_TOLERANCE == 0.5  # python's, as it was


def test_the_tolerance_is_the_components_own() -> None:
    drop = {"runtime": 99.3, "core": 98.9, "python": 96.6}
    base = {"runtime": 99.54, "core": 99.16, "python": 97.0}
    problems = cov_ratchet.compare(drop, base, cov_ratchet.TOLERANCES)
    # runtime fell 0.24 (within 0.25), core 0.26 (within 0.35), python 0.4 (within 0.5)
    assert problems == []
    problems = cov_ratchet.compare(
        {"runtime": 99.28, "core": 98.8, "python": 96.4}, base, cov_ratchet.TOLERANCES
    )
    assert [p.split(":")[0] for p in problems] == ["core", "python", "runtime"]


def test_a_component_under_its_floor_fails_even_at_its_baseline() -> None:
    problems = cov_ratchet.compare({"core": 89.0}, {"core": 89.0}, 0.5, cov_ratchet.FLOORS)
    assert problems == ["core: 89.00% is below the 90% floor"]
    assert cov_ratchet.compare({"core": 90.0}, {"core": 90.0}, 0.5, cov_ratchet.FLOORS) == []


def test_the_check_reads_lcov_and_names_the_lines_the_tolerance_and_the_old_figure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = _baseline(tmp_path / "base.json", runtime=99.0)
    report = _lcov(tmp_path / "runtime.lcov", _covered_lines(199, 200))  # 99.5%
    old = _llvm(tmp_path / "runtime.json", 98.7)
    args = [
        "check",
        "--root",
        ROOT,
        "--baseline",
        base,
        "--old",
        f"runtime={old}",
        f"runtime={report}",
    ]
    assert cov_ratchet.main(args) == 0
    out = capsys.readouterr().out
    assert "runtime 99.50% of 200 source lines, 1 missed" in out
    assert "baseline 99.00%, tolerance 0.25pp" in out
    assert "per-function figure, for comparison: 98.70%" in out


def test_one_more_missed_line_than_the_tolerance_allows_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Of 2000 lines, 0.25pp is five lines: five more may be missed, six may not."""
    base = _baseline(tmp_path / "base.json", runtime=99.5)  # 10 missed of 2000
    five = _lcov(tmp_path / "five.lcov", _covered_lines(1985, 2000))  # 15 missed: 99.25
    six = _lcov(tmp_path / "six.lcov", _covered_lines(1984, 2000))  # 16 missed: 99.20
    assert cov_ratchet.main(["check", "--root", ROOT, "--baseline", base, f"runtime={five}"]) == 0
    capsys.readouterr()
    assert cov_ratchet.main(["check", "--root", ROOT, "--baseline", base, f"runtime={six}"]) == 1
    assert (
        "FAIL runtime: 99.20% is more than 0.25pp below baseline 99.50%" in capsys.readouterr().err
    )


def test_the_check_fails_a_rust_component_under_its_floor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = _baseline(tmp_path / "base.json", relay=79.0)
    report = _lcov(tmp_path / "relay.lcov", _covered_lines(79, 100, "relay"))
    assert cov_ratchet.main(["check", "--root", ROOT, "--baseline", base, f"relay={report}"]) == 1
    assert "FAIL relay: 79.00% is below the 80% floor" in capsys.readouterr().err


def test_an_old_figure_that_cannot_be_read_is_an_error(tmp_path: Path) -> None:
    base = _baseline(tmp_path / "base.json", core=97.0)
    report = _llvm(tmp_path / "c.json", 97.0)
    args = [
        "check",
        "--baseline",
        base,
        "--old",
        f"core={tmp_path / 'none.json'}",
        f"core={report}",
    ]
    assert cov_ratchet.main(args) == 2


def test_tolerance_given_on_the_command_line_is_one_for_every_component(tmp_path: Path) -> None:
    base = _baseline(tmp_path / "base.json", runtime=99.5)
    report = _lcov(tmp_path / "r.lcov", _covered_lines(1980, 2000))  # 99.0: 0.5 below
    assert cov_ratchet.main(["check", "--root", ROOT, "--baseline", base, f"runtime={report}"]) == 1
    args = ["check", "--root", ROOT, "--baseline", base, "--tolerance", "0.5", f"runtime={report}"]
    assert cov_ratchet.main(args) == 0


def test_update_writes_the_source_line_figure(tmp_path: Path) -> None:
    base = Path(_baseline(tmp_path / "base.json", python=90.0))
    report = _lcov(tmp_path / "core.lcov", _covered_lines(1983, 2000, "core"))
    args = ["update", "--root", ROOT, "--baseline", str(base), f"core={report}"]
    assert cov_ratchet.main(args) == 0
    assert json.loads(base.read_text()) == {"components": {"core": 99.15, "python": 90.0}}


# -- only the crate's own files count -----------------------------------------------------


def _polluted(crate: str = "runtime") -> str:
    """A report of `crate` (2 of 4 lines ran) with other files in it that are all unrun, as a
    shared target directory leaves: another worktree's copy of the crate, a registry crate and
    a sibling crate, and one file whose name only starts like the crate's directory."""
    own = f"SF:{ROOT}/{crate}/src/own.rs\nDA:1,1\nDA:2,1\nDA:3,0\nDA:4,0\nend_of_record\n"
    strangers = [
        f"/other-worktree/{crate}/src/own.rs",
        "/home/u/.cargo/registry/src/index/serde-1.0/src/lib.rs",
        f"{ROOT}/relay/src/lib.rs",
        f"{ROOT}/{crate}-extra/src/lib.rs",
    ]
    rows = "".join(f"SF:{path}\nDA:1,0\nDA:2,0\nend_of_record\n" for path in strangers)
    return own + rows


def test_only_lines_inside_the_components_directory_count() -> None:
    reading = cov_ratchet.lcov_reading(_polluted(), f"{ROOT}/runtime/")
    assert (reading.lines, reading.missed, reading.percent) == (4, 2, 50.0)
    assert reading.ignored == 8  # four files of two lines each
    # Counted without the filter, the strangers swamp the figure.
    assert cov_ratchet.lcov_reading(_polluted()).percent == pytest.approx(100 * 2 / 12)


def test_the_directory_is_the_crates_not_one_that_starts_alike() -> None:
    lcov = f"SF:{ROOT}/runtime-extra/x.rs\nDA:1,0\nend_of_record\n"
    reading = cov_ratchet.lcov_reading(lcov, f"{ROOT}/runtime/")
    assert (reading.lines, reading.ignored) == (0, 1)


def test_the_check_ignores_stale_files_and_says_how_many(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = _baseline(tmp_path / "base.json", runtime=50.0)
    report = _lcov(tmp_path / "runtime.lcov", _polluted())
    assert cov_ratchet.main(["check", "--root", ROOT, "--baseline", base, f"runtime={report}"]) == 1
    out = capsys.readouterr()
    assert (
        "runtime 50.00% of 4 source lines, 2 missed (8 lines outside runtime/ left out)" in out.out
    )
    assert "is below the 90% floor" in out.err  # its own two untested lines still count


def test_a_component_with_no_crate_directory_counts_every_file(tmp_path: Path) -> None:
    reading = cov_ratchet.read_report(Path(_lcov(tmp_path / "x.lcov", _polluted())), "other")
    assert reading.ignored == 0
    assert reading.lines == 12


def test_a_report_with_none_of_the_crates_lines_is_an_error_not_a_whole_figure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A checkout reached by another path than the report names would otherwise read as
    100%: every line left out, nothing counted."""
    base = _baseline(tmp_path / "base.json", runtime=99.0)
    report = _lcov(tmp_path / "runtime.lcov", _covered_lines(1, 2, "relay"))
    assert cov_ratchet.main(["check", "--root", ROOT, "--baseline", base, f"runtime={report}"]) == 2
    assert "no line of the report is in runtime/" in capsys.readouterr().err
    update = ["update", "--root", ROOT, "--baseline", base, f"runtime={report}"]
    assert cov_ratchet.main(update) == 2
    assert json.loads(Path(base).read_text())["components"]["runtime"] == 99.0
