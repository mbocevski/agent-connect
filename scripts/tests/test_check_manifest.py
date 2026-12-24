import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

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


NAMES = """def output_names(sections):
    return {names}
"""


@pytest.mark.parametrize("where", ["test", "comment", "fixture"])
def test_text_naming_a_glob_makes_a_file_no_test_reads_pass_for_nothing(
    repo: Path, where: str
) -> None:
    """A glob in a docstring, a comment or a fixture is text, not a reference."""
    _write(repo / "testdata" / "runtime-orphan.json", "{}")
    _manifest(
        repo,
        {
            "vec.json": {"suites": ["rust", "python"]},
            "runtime-orphan.json": {"suites": ["python"]},
        },
    )
    text = {
        "test": '"""Every ``testdata/runtime-*.json``."""',
        "comment": "# see testdata/run*",
        "fixture": 'GLOB = "testdata/runtime-*.json"',
    }[where]
    _write(repo / "daemon" / "tests" / "test_set.py", text)
    assert check_manifest.check(repo) == ["runtime-orphan.json: no python test references it"]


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


# -- who writes a file: a suite of its own, or nobody any more --------------------


WRITER = "runtime/tests/vec.rs"
WRITES = 'const FILE: &str = "vec.json";\nreplay::check(FILE, &["out"], run);'


@pytest.fixture
def written_repo(tmp_path: Path) -> Path:
    _write(tmp_path / "testdata" / "vec.json", "[]\n")
    _manifest(tmp_path, {"vec.json": {"suites": ["rust"], "written_by": WRITER}})
    _write(tmp_path / WRITER, WRITES)
    return tmp_path


def test_a_file_its_rust_test_writes_passes(written_repo: Path) -> None:
    assert check_manifest.check(written_repo) == []


@pytest.mark.parametrize(
    ("writer", "text"),
    [
        ("runtime/tests/gone.rs", WRITES),
        ("daemon/tests/test_vec.py", WRITES),
        ("../runtime/tests/vec.rs", WRITES),
        (["runtime/tests/vec.rs"], WRITES),
        (WRITER, WRITES.replace("vec.json", "other.json")),
        (WRITER, 'include_str!("../../testdata/vec.json");'),
    ],
)
def test_written_by_names_a_rust_test_that_writes_the_file(
    written_repo: Path, writer: object, text: str
) -> None:
    _write(written_repo / WRITER, text)
    # Another test reads the file, so the suite itself is in order.
    _write(written_repo / "core" / "tests" / "vec.rs", '"vec.json"')
    _manifest(written_repo, {"vec.json": {"suites": ["rust"], "written_by": writer}})
    (problem,) = check_manifest.check(written_repo)
    assert problem.startswith("vec.json: 'written_by' must name a test in runtime/tests")


def _frozen(root: Path) -> dict[str, Any]:
    entry = json.loads((root / "testdata/MANIFEST.json").read_text(encoding="utf-8"))["files"]
    return dict(entry["vec.json"])


def test_a_frozen_file_changed_by_hand_is_reported(repo: Path) -> None:
    check_manifest.freeze(repo, ["vec.json"])
    assert len(_frozen(repo)["frozen"]) == 64
    assert check_manifest.check(repo) == []
    _write(repo / "testdata" / "vec.json", "[ ]")
    (problem,) = check_manifest.check(repo)
    assert problem.startswith("vec.json: frozen, and not as it was recorded")
    # Freezing it again is what a change that is meant has to show in the diff.
    before = _frozen(repo)["frozen"]
    check_manifest.freeze(repo, ["vec.json"])
    assert check_manifest.check(repo) == []
    assert _frozen(repo)["frozen"] != before


def test_a_frozen_file_has_no_writer(repo: Path) -> None:
    check_manifest.freeze(repo, ["vec.json"])
    entry = _frozen(repo) | {"written_by": WRITER}
    _manifest(repo, {"vec.json": entry})
    problems = check_manifest.check(repo)
    assert "vec.json: only one of 'frozen', 'written_by' can hold" in problems


@pytest.mark.parametrize("digest", ["", "00", 5, None])
def test_a_frozen_mark_is_a_checksum(repo: Path, digest: object) -> None:
    _manifest(repo, {"vec.json": {"suites": ["rust", "python"], "frozen": digest}})
    assert len(check_manifest.check(repo)) == 1


def test_freezing_drops_the_writer_and_the_suites_that_read_the_file_no_more(
    sidecar_repo: Path,
) -> None:
    """What stays of a sidecar once the test that wrote its file is gone."""
    sidecar = sidecar_repo / "testdata/manifest.d/vec.json"
    entry = {"description": "What é is.", "suites": ["rust", "python"], "written_by": "gone.rs"}
    _write(sidecar, json.dumps(entry))
    (sidecar_repo / "daemon/tests/test_vec.py").unlink()
    check_manifest.freeze(sidecar_repo, ["vec.json"])
    frozen = json.loads(sidecar.read_text(encoding="utf-8"))
    assert list(frozen) == ["description", "suites", "frozen"]
    assert frozen["suites"] == ["rust"]
    assert '"suites": ["rust"],' in sidecar.read_text(encoding="utf-8")
    assert "é" in sidecar.read_text(encoding="utf-8")
    assert check_manifest.check(sidecar_repo) == []


def test_freezing_leaves_the_manifests_other_lines_alone(repo: Path) -> None:
    text = """{
  "version": 1,
  "files": {
    "other.json": {
      "suites": ["rust", "python"]
    },
    "vec.json": {
      "description": "One.",
      "suites": ["rust", "python"]
    }
  }
}
"""
    _write(repo / "testdata/MANIFEST.json", text)
    check_manifest.freeze(repo, ["vec.json"])
    check_manifest.freeze(repo, ["vec.json"])  # once more changes nothing
    digest = _frozen(repo)["frozen"]
    marked = text.replace(
        '"One.",\n      "suites": ["rust", "python"]',
        f'"One.",\n      "suites": ["rust", "python"],\n      "frozen": "{digest}"',
    )
    assert (repo / "testdata/MANIFEST.json").read_text(encoding="utf-8") == marked


def test_only_a_listed_file_can_be_frozen(repo: Path) -> None:
    with pytest.raises(SystemExit, match=r"nope\.json has no entry"):
        check_manifest.freeze(repo, ["nope.json"])
