"""Every test-only binding of the core is behind ``test-hooks`` and listed.

A binding named ``_..._for_testing`` takes a seed, moves a clock or arms a
failure, so no release wheel may export it. That holds only if it is compiled
with the ``test-hooks`` feature alone, and ``scripts/check_wheel_hooks.py``
only catches a wheel that has it if ``scripts/wheel-test-hooks.txt`` names it.
Both are read from the bindings' source, so a new binding can't miss either.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ROOT / "core-py" / "src"
LISTED = ROOT / "scripts" / "wheel-test-hooks.txt"

GATE = '#[cfg(feature = "test-hooks")]'
#: A function with ``for_testing`` anywhere in its name, or such a string that
#: exports one (``m.add``, ``#[pyo3(name = ...)]``): with or without the
#: underscore, so a binding named some other way is still held to both rules.
DEFINITION = re.compile(r'(?:\bfn\s+|")(\w*(?:for_testing|FOR_TESTING)\w*)')


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _attributes(lines: list[str], at: int) -> list[str]:
    """The lines of the item starting at or above ``lines[at]``: it and the
    attributes and comments above it, up to the previous item's end."""
    found = [lines[at].strip()]
    for line in reversed(lines[:at]):
        text = line.strip()
        if text.startswith("//"):
            continue
        if not text or text.endswith((";", "{", "}", "},")):
            break
        found.append(text)
    return found


def _gated(lines: list[str], at: int) -> bool:
    """Whether the item at ``lines[at]``, or a block around it, is compiled with
    ``test-hooks`` alone."""
    if GATE in _attributes(lines, at):
        return True
    depth = _indent(lines[at])
    for i in range(at - 1, -1, -1):
        line = lines[i]
        if line.strip().endswith("{") and _indent(line) < depth:
            if GATE in _attributes(lines, i):
                return True
            depth = _indent(line)
    return False


def bindings(source: str) -> list[tuple[str, bool]]:
    """Each test-only binding ``source`` defines, and whether it is gated."""
    lines = source.splitlines()
    return [
        (match.group(1), _gated(lines, at))
        for at, line in enumerate(lines)
        if not line.strip().startswith("//")
        for match in DEFINITION.finditer(line)
    ]


#: A line that declares something a doc comment can be on.
ITEM = re.compile(
    r"^\s*(?:pub(?:\([a-z]+\))?\s+)?"
    r"(?:(?:async\s+)?(?:fn|struct|enum|const|static|mod|type)\s"  # an item
    r"|\w+:\s"  # a field
    r"|[A-Z]\w*(?:\(|,|\s\{))"  # an enum variant
)


def names_in_shipped_docs(source: str, names: set[str]) -> list[str]:
    """The names of ``names`` in a doc comment of something compiled without
    ``test-hooks``: the extension carries such a comment as a docstring."""
    lines = source.splitlines()
    found: list[str] = []
    for at, line in enumerate(lines):
        if not line.strip().startswith("///"):
            continue
        named = sorted(name for name in names if re.search(rf"{name}(?![a-zA-Z_])", line))
        if not named:
            continue
        item = next((i for i in range(at + 1, len(lines)) if ITEM.match(lines[i])), None)
        if item is None or not _gated(lines, item):
            found += named
    return found


def _all_bindings() -> list[tuple[str, str, bool]]:
    return [
        (path.relative_to(ROOT).as_posix(), name, gated)
        for path in sorted(SOURCES.rglob("*.rs"))
        for name, gated in bindings(path.read_text(encoding="utf-8"))
    ]


def _listed() -> set[str]:
    lines = LISTED.read_text(encoding="utf-8").splitlines()
    return {line for line in lines if line[:1] != "#" and "for_testing" in line.lower()}


def test_every_test_binding_is_compiled_only_with_test_hooks() -> None:
    ungated = [f"{path}: {name}" for path, name, gated in _all_bindings() if not gated]
    assert ungated == []


def test_the_wheel_check_lists_exactly_the_test_bindings() -> None:
    """Exactly: a binding that is missing is one a release wheel could hold
    unnoticed, and a listed name with no binding checks nothing."""
    assert {name for _, name, _ in _all_bindings()} == _listed()


def test_no_shipped_doc_comment_names_a_test_binding() -> None:
    """The wheel check looks for the names anywhere in the extension, so one
    in a shipped docstring fails the release build."""
    listed = _listed()
    found = [
        f"{path.relative_to(ROOT).as_posix()}: {name}"
        for path in sorted(SOURCES.rglob("*.rs"))
        for name in names_in_shipped_docs(path.read_text(encoding="utf-8"), listed)
    ]
    assert found == []


def test_a_name_in_a_shipped_doc_comment_is_reported() -> None:
    source = """
/// Seeded under `_a_for_testing`.
fn shipped() {}

/// Moved by `_b_for_testing`.
#[cfg(feature = "test-hooks")]
fn hooked() {}
"""
    assert names_in_shipped_docs(source, {"_a_for_testing", "_b_for_testing"}) == ["_a_for_testing"]


def test_an_ungated_binding_is_reported() -> None:
    source = """
#[pymethods]
impl Client {
    #[cfg(feature = "test-hooks")]
    #[pyo3(signature = (
        seed,
        now=None,
    ))]
    fn _gated_for_testing(&self) {}

    /// Gated, the comment says; it isn't.
    fn _open_for_testing(&self) {}

    #[cfg(not(feature = "test-hooks"))]
    fn _for_testing(&self) {}
}

#[cfg(feature = "test-hooks")]
pub(crate) mod gate {
    pub(crate) fn _in_a_gated_module_for_testing() {
    }
}

pub(crate) fn _after_it_for_testing() {}
"""
    assert bindings(source) == [
        ("_gated_for_testing", True),
        ("_open_for_testing", False),
        ("_for_testing", False),
        ("_in_a_gated_module_for_testing", True),
        ("_after_it_for_testing", False),
    ]


def test_a_name_of_another_shape_is_found() -> None:
    source = """
fn open_for_testing() {}
fn _open_for_testing_with_seed() {}
"""
    assert bindings(source) == [("open_for_testing", False), ("_open_for_testing_with_seed", False)]


def test_a_binding_exported_by_name_is_found() -> None:
    source = """
    m.add("_BUILT_FOR_TESTING", 1)?;
    #[cfg(feature = "test-hooks")]
    m.add("_OTHER_FOR_TESTING", 2)?;
"""
    assert bindings(source) == [("_BUILT_FOR_TESTING", False), ("_OTHER_FOR_TESTING", True)]
