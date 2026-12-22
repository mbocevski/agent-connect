import importlib.util
import sys
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

import agentconnect_core as ac
from agentconnect.runtime.runtime import TEST_BUILD_MARKER


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_wheel_hooks", Path(__file__).resolve().parents[1] / "check_wheel_hooks.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_wheel_hooks"] = module
    spec.loader.exec_module(module)
    return module


check = _load()


def _wheel(tmp: Path, name: str, native: bytes) -> Path:
    path = tmp / name
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("agentconnect_core/__init__.py", "")
        z.writestr("agentconnect_core/_native.abi3.so", native)
    return path


def test_a_wheel_without_hooks_passes(tmp_path: Path) -> None:
    clean = _wheel(tmp_path, "clean.whl", b"\x7fELF ... create_knock ... add_knock")
    assert check.hooks_in(clean) == []
    assert check.main([str(clean)]) == 0


@pytest.mark.parametrize("name", [h.decode() for h in check.listed_hooks()])
def test_each_listed_hook_fails_a_wheel(tmp_path: Path, name: str) -> None:
    """A wheel whose extension holds a listed name or string fails, whichever it
    is: the cases are the file's own lines, so a hook added to it is covered."""
    hooked = _wheel(tmp_path, "hooked.whl", b"\x7fELF " + name.encode() + b" more")
    # (A name that contains another, as the open drop gate's does the drop gate's,
    # is found with it.)
    assert name in check.hooks_in(hooked)
    assert check.main([str(hooked)]) == 1


def test_a_wheel_with_several_hooks_names_each(tmp_path: Path) -> None:
    hooks = [b"_one_for_testing", b"_two_for_testing", b"_three_for_testing"]
    hooked = _wheel(tmp_path, "two.whl", b"\x7fELF _two_for_testing 0 _one_for_testing")
    assert check.hooks_in(hooked, hooks) == ["_one_for_testing", "_two_for_testing"]


def test_the_file_is_read_without_its_comments_and_blank_lines(tmp_path: Path) -> None:
    listed = tmp_path / "hooks.txt"
    listed.write_text("# a comment\n\n_a_for_testing\n  _b_for_testing  \n# _c_for_testing\n")
    assert check.listed_hooks(listed) == [b"_a_for_testing", b"_b_for_testing"]


def test_the_file_stays_in_order_and_without_repeats() -> None:
    """One name per line in byte order: a pull request that adds one lands on
    a line of its own, and two that add different ones don't conflict."""
    names = check.listed_hooks()
    assert names, "the file lists hooks"
    assert names == sorted(set(names)), "one per line, in byte order, none twice"
    assert all(n == n.strip() and b" " not in n for n in names)


def test_the_development_build_carries_the_test_strings() -> None:
    """The strings the check looks for besides the bindings are in the
    extension the test environment built."""
    native = Path(ac._native.__file__).read_bytes()
    for text in (h for h in check.listed_hooks() if not h.startswith(b"_")):
        assert text in native, text


def test_the_node_hand_over_hook_fails_a_wheel(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "handover.whl", b"\x7fELF _hand_over_for_testing")
    assert check.hooks_in(hooked) == ["_hand_over_for_testing"]
    assert check.main([str(hooked)]) == 1


def test_the_node_adapters_thread_hook_fails_a_wheel(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "dispatch.whl", b"\x7fELF _node_dispatchers_for_testing")
    assert check.hooks_in(hooked) == ["_node_dispatchers_for_testing"]
    assert check.main([str(hooked)]) == 1


def test_the_development_build_has_the_hooks() -> None:
    """The test environment (uv sync) builds the core with ``test-hooks``;
    the names the check looks for are the ones that build exports."""
    for hook in (h for h in check.listed_hooks() if h.startswith(b"_")):
        name = hook.decode()
        owners = (ac.Client, ac.Door, ac.DirectoryKey, ac.Identity, ac.Node, ac._native)
        assert any(hasattr(owner, name) for owner in owners), name


def test_the_hosts_test_build_marker_is_a_hook_no_wheel_may_have(tmp_path: Path) -> None:
    """The hosts tell the test build by this binding (``host_options``): it
    must stay one this check keeps out of a wheel, and one the test build
    has, so a rename fails here rather than passing a build off as the other."""
    assert TEST_BUILD_MARKER.encode() in check.listed_hooks()
    assert hasattr(ac.Node, TEST_BUILD_MARKER)
    hooked = _wheel(tmp_path, "marker.whl", b"\x7fELF " + TEST_BUILD_MARKER.encode())
    assert check.hooks_in(hooked) == [TEST_BUILD_MARKER]
