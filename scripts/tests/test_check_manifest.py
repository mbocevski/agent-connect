import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_manifest", Path(__file__).resolve().parents[1] / "check_manifest.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_manifest"] = module
    spec.loader.exec_module(module)
    return module


check_manifest = _load()
REPO = Path(__file__).resolve().parents[2]


def _write(path: Path, text: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _manifest(root: Path, files: dict[str, object]) -> None:
    _write(root / "testdata" / "MANIFEST.json", json.dumps({"version": 1, "files": files}))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _write(tmp_path / "testdata" / "vec.json", "[]")
    _manifest(tmp_path, {"vec.json": {"suites": ["rust", "python"]}})
    _write(tmp_path / "core" / "tests" / "vec.rs", 'include_str!("../../testdata/vec.json");')
    _write(tmp_path / "daemon" / "tests" / "test_vec.py", "NAME = 'vec.json'")
    return tmp_path


def test_real_repository_is_consistent() -> None:
    assert check_manifest.check(REPO) == []


def test_consistent_repo_passes(repo: Path) -> None:
    assert check_manifest.check(repo) == []


def test_missing_manifest(tmp_path: Path) -> None:
    assert "is missing" in check_manifest.check(tmp_path)[0]


def test_malformed_manifest(repo: Path) -> None:
    _write(repo / "testdata" / "MANIFEST.json", "{not json")
    assert "malformed" in check_manifest.check(repo)[0]
    _write(repo / "testdata" / "MANIFEST.json", "[]")
    assert "malformed" in check_manifest.check(repo)[0]


def test_file_not_in_manifest(repo: Path) -> None:
    _write(repo / "testdata" / "sub" / "extra.json")
    assert check_manifest.check(repo) == [
        "sub/extra.json: in testdata/ but not listed in MANIFEST.json or manifest.d/"
    ]


def test_manifest_entry_without_file(repo: Path) -> None:
    (repo / "testdata" / "vec.json").unlink()
    assert check_manifest.check(repo) == [
        "vec.json: listed in MANIFEST.json but missing from testdata/"
    ]


@pytest.mark.parametrize(
    ("suite", "path"),
    [("rust", "core/tests/vec.rs"), ("python", "daemon/tests/test_vec.py")],
)
def test_unreferenced_by_declared_suite(repo: Path, suite: str, path: str) -> None:
    _write(repo / path, "// nothing here")
    assert check_manifest.check(repo) == [f"vec.json: no {suite} test references it"]


def test_only_declared_suites_are_required(repo: Path) -> None:
    _manifest(repo, {"vec.json": {"suites": ["python"]}})
    (repo / "core" / "tests" / "vec.rs").unlink()
    assert check_manifest.check(repo) == []


def test_python_non_test_files_do_not_count(repo: Path) -> None:
    _write(repo / "daemon" / "tests" / "test_vec.py", "")
    _write(repo / "daemon" / "src" / "helper.py", "NAME = 'vec.json'")
    assert check_manifest.check(repo) == ["vec.json: no python test references it"]


def test_bad_suites_are_reported(repo: Path) -> None:
    _manifest(repo, {"vec.json": {"suites": []}})
    assert "non-empty list" in check_manifest.check(repo)[0]
    _manifest(repo, {"vec.json": {"suites": ["go"]}})
    assert "unknown suite 'go'" in check_manifest.check(repo)[0]


def test_build_dirs_are_ignored(repo: Path) -> None:
    (repo / "core" / "tests" / "vec.rs").unlink()
    _write(repo / "target" / "debug" / "x.rs", "vec.json")
    assert check_manifest.check(repo) == ["vec.json: no rust test references it"]


def test_main_exit_codes(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert check_manifest.main([str(repo)]) == 0
    assert "ok" in capsys.readouterr().out
    _write(repo / "testdata" / "extra.json")
    assert check_manifest.main([str(repo)]) == 1
    assert "extra.json" in capsys.readouterr().err


def _sidecar(root: Path, name: str, entry: object) -> None:
    _write(root / "testdata" / "manifest.d" / name, json.dumps(entry))


@pytest.fixture
def sidecar_repo(repo: Path) -> Path:
    """``vec.json``'s entry in a sidecar instead of the manifest."""
    _manifest(repo, {})
    _sidecar(repo, "vec.json", {"suites": ["rust", "python"]})
    _write(repo / "testdata" / "manifest.d" / "README.md", "sidecars")
    return repo


def test_an_entry_in_a_sidecar_counts(sidecar_repo: Path) -> None:
    assert check_manifest.check(sidecar_repo) == []


def test_a_sidecar_mirrors_a_nested_data_file(sidecar_repo: Path) -> None:
    _write(sidecar_repo / "testdata" / "sub" / "deep.json", "[]")
    _sidecar(sidecar_repo, "sub/deep.json", {"suites": ["python"]})
    _write(sidecar_repo / "daemon" / "tests" / "test_deep.py", "NAME = 'deep.json'")
    assert check_manifest.check(sidecar_repo) == []


def test_listed_in_both_the_manifest_and_a_sidecar_fails(repo: Path) -> None:
    _sidecar(repo, "vec.json", {"suites": ["rust", "python"]})
    assert check_manifest.check(repo) == [
        "vec.json: listed both in MANIFEST.json and in manifest.d/vec.json"
    ]


def test_a_sidecar_without_its_data_file_fails(sidecar_repo: Path) -> None:
    (sidecar_repo / "testdata" / "vec.json").unlink()
    assert check_manifest.check(sidecar_repo) == [
        "vec.json: listed in manifest.d/vec.json but missing from testdata/"
    ]


def test_a_data_file_with_neither_entry_fails(sidecar_repo: Path) -> None:
    (sidecar_repo / "testdata" / "manifest.d" / "vec.json").unlink()
    assert check_manifest.check(sidecar_repo) == [
        "vec.json: in testdata/ but not listed in MANIFEST.json or manifest.d/"
    ]


@pytest.mark.parametrize(
    ("entry", "problem"),
    [
        ({"suites": []}, "non-empty list"),
        ({"description": "no suites"}, "non-empty list"),
        ({"suites": ["go"]}, "unknown suite"),
    ],
)
def test_a_sidecar_is_held_to_the_suite_rules(
    sidecar_repo: Path, entry: object, problem: str
) -> None:
    _sidecar(sidecar_repo, "vec.json", entry)
    assert problem in check_manifest.check(sidecar_repo)[0]


def test_a_sidecars_declared_suite_must_reference_the_file(sidecar_repo: Path) -> None:
    _write(sidecar_repo / "core" / "tests" / "vec.rs", "// nothing here")
    assert check_manifest.check(sidecar_repo) == ["vec.json: no rust test references it"]


@pytest.mark.parametrize("text", ["{not json", "[]", '"vec"'])
def test_a_malformed_sidecar_fails(sidecar_repo: Path, text: str) -> None:
    _write(sidecar_repo / "testdata" / "manifest.d" / "vec.json", text)
    problems = check_manifest.check(sidecar_repo)
    assert problems[0].startswith("manifest.d/vec.json is malformed")
    assert "vec.json: in testdata/ but not listed in MANIFEST.json or manifest.d/" in problems


def test_only_sidecars_and_the_readme_belong_beside_them(sidecar_repo: Path) -> None:
    _write(sidecar_repo / "testdata" / "manifest.d" / "vectors.bin", "data")
    assert check_manifest.check(sidecar_repo) == [
        "manifest.d/vectors.bin: not a sidecar (a .json file named as its data file)"
    ]


def test_a_manifest_entry_that_isnt_an_object_is_reported(repo: Path) -> None:
    _manifest(repo, {"vec.json": "rust"})
    assert check_manifest.check(repo) == ["vec.json: its entry isn't an object"]
