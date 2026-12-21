import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]


def _load() -> ModuleType:
    sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location("cov_diff", SCRIPTS / "cov_diff.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["cov_diff"] = module
    spec.loader.exec_module(module)
    return module


cov_diff = _load()


@pytest.mark.parametrize(
    ("relative", "test_code"),
    [
        ("runtime/tests/a.rs", True),
        ("runtime/src/node/tests/b.rs", True),
        ("runtime/src/platform/keyring_keystore/tests.rs", True),
        ("runtime/src/node.rs", False),
        ("runtime/src/node/testing.rs", False),
        ("runtime/src/tests_of_nothing.rs", False),
    ],
)
def test_a_file_is_test_code_by_its_place_and_name(relative: str, test_code: bool) -> None:
    assert cov_diff.is_test_file(relative) is test_code


def test_code_after_the_test_module_starts_is_test_code() -> None:
    source = "fn a() {}\n\n#[cfg(test)]\n#[allow(clippy::x)]\nmod tests {\n    fn t() {}\n}\n"
    assert cov_diff.test_module_start(source) == 3
    # An attribute on a helper that isn't a module doesn't start it.
    helper = "#[cfg(test)]\nfn only_in_tests() {}\nfn b() {}\n"
    assert cov_diff.test_module_start(helper) is None
    assert cov_diff.test_module_start("fn nothing() {}\n") is None


@pytest.mark.parametrize(
    ("runnable", "uncovered", "fails"),
    [
        (100, 8, False),  # eight is allowed whatever the share
        (100, 9, True),  # more than eight and 9% of the lines
        (1000, 9, False),  # more than eight but under 2%
        (1000, 21, True),  # over both
        (1000, 20, False),  # exactly 2% is allowed
        (0, 0, False),
    ],
)
def test_it_fails_only_above_both_limits(runnable: int, uncovered: int, fails: bool) -> None:
    assert cov_diff.fails(runnable, uncovered) is fails


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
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


def _repo(tmp_path: Path, added: int, covered: int) -> tuple[Path, Path]:
    """A repository whose second commit adds `added` code lines to a runtime file
    (the first `covered` of them run), and a test module that holds more lines no
    test ran. Returns the checkout and the lcov report."""
    src = tmp_path / "runtime" / "src"
    src.mkdir(parents=True)
    (src / "a.rs").write_text("fn old() {}\n")
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")
    body = "".join(f"fn f{i}() {{}}\n" for i in range(added))
    tests = (
        "#[cfg(test)]\nmod tests {\n" + "".join(f"    fn t{i}() {{}}\n" for i in range(20)) + "}\n"
    )
    (src / "a.rs").write_text("fn old() {}\n" + body + tests)
    (tmp_path / "runtime" / "tests").mkdir()
    (tmp_path / "runtime" / "tests" / "t.rs").write_text("fn x() {}\n" * 30)
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "change")
    records = ["DA:1,1"]
    records += [f"DA:{2 + i},{1 if i < covered else 0}" for i in range(added)]
    first_test = 2 + added
    records += [f"DA:{first_test + 2 + i},0" for i in range(20)]
    report = tmp_path / "runtime.lcov"
    report.write_text(
        f"SF:{src / 'a.rs'}\n" + "\n".join(records) + "\nend_of_record\n"
        f"SF:{tmp_path / 'runtime' / 'tests' / 't.rs'}\nDA:1,0\nend_of_record\n"
    )
    return tmp_path, report


def test_a_pull_request_with_too_many_uncovered_lines_fails_and_names_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, report = _repo(tmp_path, added=40, covered=20)
    code = cov_diff.main(["--base", "HEAD^1", "--root", str(root), f"runtime={report}"])
    out = capsys.readouterr().out
    assert code == 1
    assert "FAIL runtime: 20 of the 40 lines" in out
    assert "runtime/src/a.rs:22" in out
    assert "runtime/src/a.rs:41" in out
    # Neither the module's 20 untested test lines nor the tests/ file count.
    assert "runtime/tests" not in out
    assert out.count("  runtime/src/a.rs:") == 20


def test_a_pull_request_within_the_limits_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, report = _repo(tmp_path, added=40, covered=33)
    code = cov_diff.main(["--base", "HEAD^1", "--root", str(root), f"runtime={report}"])
    out = capsys.readouterr().out
    assert code == 0
    assert out.startswith("cov_diff: ok runtime: 7 of the 40 lines")
    assert "runtime/src" not in out.replace("cov_diff:", "")


def test_a_component_that_is_not_rust_is_refused(tmp_path: Path) -> None:
    root, report = _repo(tmp_path, added=1, covered=1)
    assert cov_diff.main(["--base", "HEAD^1", "--root", str(root), f"python={report}"]) == 2
