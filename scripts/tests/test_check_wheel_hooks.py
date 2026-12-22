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


def test_a_wheel_with_a_hook_fails(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "hooked.whl", b"\x7fELF _add_knock_unchecked_for_testing")
    assert check.hooks_in(hooked) == ["_add_knock_unchecked_for_testing"]
    assert check.main([str(hooked)]) == 1
    assert check.main([]) == 2


def test_the_unchecked_commit_hook_fails_a_wheel(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "commit.whl", b"\x7fELF _commit_unchecked_for_testing")
    assert check.hooks_in(hooked) == ["_commit_unchecked_for_testing"]
    assert check.main([str(hooked)]) == 1


def test_the_authorization_hook_fails_a_wheel(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "authorize.whl", b"\x7fELF _authorize_for_testing")
    assert check.hooks_in(hooked) == ["_authorize_for_testing"]
    assert check.main([str(hooked)]) == 1


def test_the_seeded_token_hook_fails_a_wheel(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "token.whl", b"\x7fELF _issue_token_for_testing")
    assert check.hooks_in(hooked) == ["_issue_token_for_testing"]
    assert check.main([str(hooked)]) == 1


@pytest.mark.parametrize("hook", ["_arm", "", "_open"])
def test_the_node_drop_gate_fails_a_wheel(tmp_path: Path, hook: str) -> None:
    name = f"{hook}_drop_gate_for_testing"
    hooked = _wheel(tmp_path, "gate.whl", b"\x7fELF " + name.encode())
    assert name in check.hooks_in(hooked)
    assert check.main([str(hooked)]) == 1


def test_the_isolation_hook_fails_a_wheel(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "isolation.whl", b"\x7fELF _set_isolation_for_testing")
    assert check.hooks_in(hooked) == ["_set_isolation_for_testing"]


def test_the_runtime_thread_hook_fails_a_wheel(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "runtime.whl", b"\x7fELF _in_the_runtime_for_testing")
    assert check.hooks_in(hooked) == ["_in_the_runtime_for_testing"]
    assert check.main([str(hooked)]) == 1


def test_the_build_directory_fails_a_wheel(tmp_path: Path) -> None:
    """The directory the extension was built from names the builder's home
    directory: a wheel that exports it fails."""
    hooked = _wheel(tmp_path, "built-from.whl", b"\x7fELF _BUILT_FROM_FOR_TESTING")
    assert check.hooks_in(hooked) == ["_BUILT_FROM_FOR_TESTING"]
    assert check.main([str(hooked)]) == 1


@pytest.mark.parametrize("name", ["_open_for_testing", "_advance_for_testing"])
def test_the_test_nodes_seed_and_clock_fail_a_wheel(tmp_path: Path, name: str) -> None:
    hooked = _wheel(tmp_path, "node.whl", b"ELF " + name.encode())
    assert check.hooks_in(hooked) == [name]
    assert check.main([str(hooked)]) == 1


def test_the_node_inbox_read_fails_a_wheel(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "inbox.whl", b"\x7fELF _inbox_state_for_testing")
    assert check.hooks_in(hooked) == ["_inbox_state_for_testing"]
    assert check.main([str(hooked)]) == 1


def test_the_node_log_switch_fails_a_wheel(tmp_path: Path) -> None:
    hooked = _wheel(tmp_path, "log.whl", b"\x7fELF AC_TEST_NODE_LOG")
    assert check.hooks_in(hooked) == ["AC_TEST_NODE_LOG"]
    assert check.main([str(hooked)]) == 1


def test_the_development_build_carries_the_test_strings() -> None:
    """The strings the check looks for besides the bindings are in the
    extension the test environment built."""
    native = Path(ac._native.__file__).read_bytes()
    for text in check.TEST_STRINGS:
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
    for hook in check.TEST_HOOKS:
        name = hook.decode()
        owners = (ac.Client, ac.DirectoryKey, ac.Node, ac._native)
        assert any(hasattr(owner, name) for owner in owners), name


def test_the_hosts_test_build_marker_is_a_hook_no_wheel_may_have(tmp_path: Path) -> None:
    """The hosts tell the test build by this binding (``host_options``): it
    must stay one this check keeps out of a wheel, and one the test build
    has, so a rename fails here rather than passing a build off as the other."""
    assert TEST_BUILD_MARKER.encode() in check.TEST_HOOKS
    assert hasattr(ac.Node, TEST_BUILD_MARKER)
    hooked = _wheel(tmp_path, "marker.whl", b"\x7fELF " + TEST_BUILD_MARKER.encode())
    assert check.hooks_in(hooked) == [TEST_BUILD_MARKER]
