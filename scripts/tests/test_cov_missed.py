import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]


def _load() -> ModuleType:
    sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location("cov_missed", SCRIPTS / "cov_missed.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["cov_missed"] = module
    spec.loader.exec_module(module)
    return module


cov_missed = _load()

LCOV = """\
SF:/w/runtime/src/a.rs
DA:1,5
DA:2,0
DA:3,0
DA:4,2
DA:7,0
end_of_record
SF:/w/runtime/src/b.rs
DA:1,0
DA:1,3
DA:2,0
end_of_record
SF:/w/core/src/c.rs
DA:9,0
end_of_record
"""


def test_the_missed_lines_are_those_no_record_ran() -> None:
    """A line one instantiation ran is covered, as the ratchet counts it."""
    assert cov_missed.missed_by_file(LCOV) == {
        "/w/runtime/src/a.rs": [2, 3, 7],
        "/w/runtime/src/b.rs": [2],
        "/w/core/src/c.rs": [9],
    }


def test_a_crates_directory_keeps_only_its_files() -> None:
    kept = cov_missed.missed_by_file(LCOV, "/w/runtime/")
    assert sorted(kept) == ["/w/runtime/src/a.rs", "/w/runtime/src/b.rs"]


@pytest.mark.parametrize(
    ("lines", "text"),
    [([], ""), ([5], "5"), ([3, 1, 2, 7, 9, 8], "1-3,7-9"), ([1, 3], "1,3")],
)
def test_runs_of_lines_are_written_as_ranges(lines: list[int], text: str) -> None:
    assert cov_missed.ranges(lines) == text


def test_a_diff_gives_the_lines_it_adds_or_changes() -> None:
    diff = (
        "diff --git a/x.rs b/x.rs\n--- a/x.rs\n+++ b/x.rs\n"
        "@@ -3,0 +4,2 @@ fn f()\n+a\n+b\n"
        "@@ -9 +11 @@\n-old\n+new\n"
        "@@ -20,2 +21,0 @@\n-gone\n-gone\n"
        "diff --git a/y.rs b/y.rs\n--- a/y.rs\n+++ /dev/null\n"
    )
    assert cov_missed.changed_lines(diff) == {"x.rs": {4, 5, 11}}


def test_since_keeps_the_lines_a_branch_changed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def git(*args: str) -> None:
        subprocess.run(
            [
                "git",
                "-C",
                str(tmp_path),
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@x.test",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            check=True,
            capture_output=True,
        )

    (tmp_path / "runtime" / "src").mkdir(parents=True)
    source = tmp_path / "runtime" / "src" / "a.rs"
    source.write_text("one\ntwo\nthree\n")
    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-qm", "base")
    source.write_text("one\ntwo\nthree\nfour\nfive\n")
    report = tmp_path / "r.lcov"
    report.write_text(f"SF:{source}\nDA:2,0\nDA:3,1\nDA:4,0\nDA:5,1\nend_of_record\n")
    code = cov_missed.main(
        ["--component", "runtime", "--root", str(tmp_path), "--since", "HEAD", str(report)]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert out.splitlines()[0] == "missed 1 lines in 1 files"
    assert "runtime/src/a.rs: 4" in out
    # Without --since both gaps show.
    cov_missed.main(["--component", "runtime", "--root", str(tmp_path), str(report)])
    assert "missed 2 lines in 1 files" in capsys.readouterr().out
