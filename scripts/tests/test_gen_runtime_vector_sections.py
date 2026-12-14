"""The per-section vector modules of scripts/gen_runtime_vectors.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parents[2]


def _generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "gen_runtime_vectors", REPO / "scripts" / "gen_runtime_vectors.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["gen_runtime_vectors"] = module
    spec.loader.exec_module(module)
    return module


gen = _generator()

SECTION = """FILE = "{file}"


def vectors(gen):
    return {{"seed": gen.SEED, "cases": [{{"n": {n}}}]}}
"""


def _section(directory: Path, stem: str, file: str, n: int = 1) -> None:
    (directory / f"{stem}.py").write_text(SECTION.format(file=file, n=n), encoding="utf-8")


def test_sections_are_found_by_glob_in_the_order_of_their_names(tmp_path: Path) -> None:
    _section(tmp_path, "b_second", "runtime-second.json")
    _section(tmp_path, "a_first", "runtime-first-one.json")
    (tmp_path / "README.md").write_text("not a section", encoding="utf-8")
    found = gen.section_outputs(tmp_path)
    assert [p.name for p in found] == ["runtime-first-one.json", "runtime-second.json"]
    assert all(p.parent == gen.ROOT / "testdata" for p in found)


def test_a_section_is_rendered_as_the_generator_renders_a_file(tmp_path: Path) -> None:
    _section(tmp_path, "one", "runtime-one.json", n=7)
    (text,) = gen.section_outputs(tmp_path).values()
    assert text == gen.render({"seed": gen.SEED, "cases": [{"n": 7}]})
    assert text.splitlines()[3] == '{"n":7}'


def test_a_name_with_a_leading_underscore_is_not_a_section(tmp_path: Path) -> None:
    _section(tmp_path, "_helpers", "runtime-helpers.json")
    assert gen.section_outputs(tmp_path) == {}


@pytest.mark.parametrize(
    "file",
    [
        "leaves.json",
        "runtime-Bad.json",
        "runtime-.json",
        "runtime-a_b.json",
        "../runtime-x.json",
        "runtime-x.txt",
    ],
)
def test_a_file_name_outside_runtime_name_json_is_refused(tmp_path: Path, file: str) -> None:
    _section(tmp_path, "one", file)
    with pytest.raises(SystemExit, match=r"is not runtime-<name>\.json"):
        gen.section_outputs(tmp_path)


def test_two_sections_for_one_file_are_refused(tmp_path: Path) -> None:
    _section(tmp_path, "one", "runtime-same.json")
    _section(tmp_path, "two", "runtime-same.json")
    with pytest.raises(SystemExit, match=r"two\.py: runtime-same\.json is written by another"):
        gen.section_outputs(tmp_path)


def test_a_section_for_a_file_the_generator_writes_itself_is_refused(tmp_path: Path) -> None:
    _section(tmp_path, "one", "runtime-expire.json")
    taken = frozenset({gen.ROOT / "testdata" / "runtime-expire.json"})
    with pytest.raises(SystemExit, match=r"runtime-expire\.json is written by another"):
        gen.section_outputs(tmp_path, taken)


def test_the_sections_in_the_repository_write_files_that_have_an_entry() -> None:
    manifest = (REPO / "testdata" / "MANIFEST.json").read_text(encoding="utf-8")
    # Only the names are looked at, so the vectors aren't made: that took ten
    # seconds and more on a busy machine, for nothing the test reads.
    for out in gen.section_files():
        assert out.name in manifest or (REPO / "testdata" / "manifest.d" / out.name).exists()
