import importlib.util
import sys
import textwrap
import tomllib
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "classify_tests", Path(__file__).resolve().parents[1] / "classify_tests.py"
)
assert _spec is not None
assert _spec.loader is not None
ct = importlib.util.module_from_spec(_spec)
sys.modules["classify_tests"] = ct
_spec.loader.exec_module(ct)


def test_the_committed_classification_is_current() -> None:
    """A new or changed test in daemon/tests fails here until the list is
    written again: each one is classified (harness/CONTRACT.md)."""
    assert ct.main([]) == 0, "run `python scripts/classify_tests.py --write` and commit it"


def test_every_contract_test_takes_the_runtime_under_test() -> None:
    """A contract test reads the runtime from ``runtime_api``, so it runs on
    every runtime, and on ``rust`` it is expected to fail until the port."""
    contract = tomllib.loads(ct.OUT.read_text(encoding="utf-8"))["contract"]
    assert contract
    for test in contract:
        file, name = test.split("::", 1)
        m = ct.load(ct.TESTS / file)
        (fn,) = [f for n, f in ct.tests_of(m) if n == name]
        assert ct.RUNTIME_FIXTURE in ct._params(fn), test


def _classify(source: str) -> dict[str, tuple[str, str]]:
    m = ct.load(Path("test_x.py"), textwrap.dedent(source))
    return {name: ct.classify(m, fn) for name, fn in ct.tests_of(m)}


@pytest.mark.parametrize(
    ("source", "kind", "reason"),
    [
        (
            """
            from agentconnect.runtime.engine import Engine
            def test_a(): Engine
            """,
            "python_internal",
            "uses Engine from agentconnect.runtime.engine",
        ),
        (
            """
            from agentconnect.store import Store
            def helper(): return Store
            def test_a(): helper()
            """,
            "python_internal",
            "uses Store from agentconnect.store",
        ),
        (
            """
            import pytest
            from agentconnect.limits import Limits
            @pytest.fixture
            def lim(): return Limits()
            def test_a(lim): pass
            """,
            "python_internal",
            "uses Limits from agentconnect.limits",
        ),
        (
            """
            def test_a(monkeypatch):
                monkeypatch.setattr("agentconnect.relay.connect", None)
            """,
            "python_internal",
            "patches agentconnect.relay.connect",
        ),
        (
            """
            from agentconnect.runtime import Runtime
            def test_a(): Runtime()._engine
            """,
            "python_internal",
            "reads private Runtime()._engine",
        ),
        (
            """
            import agentconnect_core as ac
            from agentconnect.runtime import Runtime
            def test_a(): Runtime(ac.Identity._generate_for_testing(1))
            """,
            "contract",
            "",
        ),
        (
            """
            from agentconnect.runtime.errors import DaemonError
            from agentconnect.tasks import cancel_and_wait
            def test_a(): cancel_and_wait, DaemonError
            """,
            "host",
            "",
        ),
        (
            """
            from agentconnect.runtime.errors import error_reply
            def test_a(): error_reply
            """,
            "python_internal",
            "uses error_reply from agentconnect.runtime.errors",
        ),
        (
            """
            from agentconnect.webhook import WebhookAdapter
            def test_a(): WebhookAdapter()._client
            """,
            "host",
            "",
        ),
        (
            """
            def test_a(runtime_api): runtime_api.AgentApi
            """,
            "contract",
            "",
        ),
    ],
)
def test_the_rule(source: str, kind: str, reason: str) -> None:
    assert _classify(source)["test_a"] == (kind, reason)


def test_only_the_host_tests_of_a_vector_module_are_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = textwrap.dedent(
        """
        from agentconnect.runtime import Runtime
        from agentconnect.runtime.engine import Engine
        def test_fresh(): pass
        def test_contract(runtime_api): runtime_api.AgentApi
        def test_internal(): Engine
        """
    )
    for module in ("test_x_vectors.py", "test_x_vector.py", "test_vectors_x.py"):
        (tmp_path / module).write_text(source, encoding="utf-8")
    monkeypatch.setattr(ct, "TESTS", tmp_path)
    found = ct.classification()
    # A contract or Python-internal test in a vector module is still listed.
    assert "test_x_vectors.py::test_contract" in found["contract"]
    assert "test_x_vectors.py::test_internal" in found["python_internal"]
    assert sorted(found["host"]) == [
        "test_vectors_x.py::test_fresh",
        "test_x_vector.py::test_fresh",
    ]
