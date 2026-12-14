import importlib.util
import sys
from pathlib import Path

from agentconnect.runtime.api import ROUTE_SPECS

_spec = importlib.util.spec_from_file_location(
    "gen_api_routes", Path(__file__).resolve().parents[1] / "gen_api_routes.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_api_routes"] = gen
_spec.loader.exec_module(gen)

_ref = importlib.util.spec_from_file_location(
    "gen_reference_routes", Path(__file__).resolve().parents[1] / "gen_reference.py"
)
assert _ref is not None
assert _ref.loader is not None
ref = importlib.util.module_from_spec(_ref)
sys.modules["gen_reference_routes"] = ref
_ref.loader.exec_module(ref)


def test_the_rust_route_table_is_the_pythons() -> None:
    """The drift test: routes.json is what gen_api_routes.py writes."""
    assert gen.OUT.read_text(encoding="utf-8") == gen.table(), (
        "runtime/src/api_server/routes.json is stale: run scripts/gen_api_routes.py"
    )


def test_the_table_reads_back_as_the_route_specs() -> None:
    """Nothing is lost on the way: optional shapes included."""
    assert ref.route_specs() == list(ROUTE_SPECS)


def test_check_fails_on_a_stale_table(tmp_path: Path, monkeypatch) -> None:
    out = tmp_path / "routes.json"
    out.write_text("[]\n", encoding="utf-8")
    monkeypatch.setattr(gen, "OUT", out)
    monkeypatch.setattr(gen, "ROOT", tmp_path)
    assert gen.main(["gen", "--check"]) == 1
    assert gen.main(["gen"]) == 0
    assert gen.main(["gen", "--check"]) == 0
