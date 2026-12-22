"""Who imports the Python store outside the runtime. The linter refuses it
(``TID251`` in pyproject.toml), and a ``noqa`` passes the linter, so the
exceptions are listed here: a new one fails, and so does one that is gone
but still listed. The list only shrinks."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [ROOT / "daemon" / "src", ROOT / "sdk" / "python" / "src"]
#: The runtime, which owns the store, and the store itself.
OWNERS = ("agentconnect/runtime/", "agentconnect/store.py")
STORE = "agentconnect.store"

#: Each file that still imports the store, with what removes it.
KNOWN = {
    "agentconnect/a2a_adapter/adapter.py": "the A2A adapter's state moving to the node's store",
    "agentconnect/a2a_adapter/seen.py": "the A2A adapter's state moving to the node's store",
    "agentconnect/policy.py": "the Python runtime's removal: only it hands the policy a store",
}


def imports_store(source: str, package: str) -> bool:
    """Whether ``source``, a module of ``package``, imports the store or a
    name from it, however it is spelled."""
    for node in ast.walk(ast.parse(source)):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            parts = package.split(".")
            base = ".".join(parts[: len(parts) - node.level + 1]) if node.level else ""
            module = ".".join(p for p in (base, node.module or "") if p != "")
            names = [module, *(f"{module}.{a.name}" for a in node.names)]
        if any(n == STORE or n.startswith(STORE + ".") for n in names):
            return True
    return False


def test_every_spelling_of_the_import_is_seen() -> None:
    package = "agentconnect.a2a_adapter"
    for source in (
        "import agentconnect.store",
        "import agentconnect.store as s",
        "from agentconnect import store",
        "from agentconnect.store import Store",
        "from .. import store",
        "from ..store import Store",
        "if TYPE_CHECKING:\n    from agentconnect.store import Store",
        "def f():\n    from agentconnect.store import Store",
    ):
        assert imports_store(source, package), source
    for source in (
        "from agentconnect import storefront",
        "from agentconnect.runtime import Runtime",
        "from .store import x",
        "import store",
    ):
        assert not imports_store(source, package), source


def test_only_the_known_files_outside_the_runtime_import_the_store() -> None:
    found = set()
    for root in SOURCES:
        for path in root.rglob("*.py"):
            name = path.relative_to(root).as_posix()
            if name.startswith(OWNERS):
                continue
            package = ".".join(path.relative_to(root).parent.parts)
            if imports_store(path.read_text(encoding="utf-8"), package):
                found.add(name)
    assert found == set(KNOWN), "the store is the runtime's: see KNOWN"
