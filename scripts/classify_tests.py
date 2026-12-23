"""Classify the tests in ``daemon/tests`` for the runtime contract (ADR-011,
phase 0), by a mechanical rule on what each test reaches.

A test reaches its own body, the fixtures it takes, the module's autouse
fixtures, and the module-level functions and classes those use, transitively.
It is:

* ``python_internal`` if what it reaches uses a name from a runtime submodule
  (``agentconnect.runtime.<x>``, which ADR-005 keeps from the hosts) or from
  one of the runtime's leaf modules (:data:`LEAVES`, which ADR-011 ports with
  the engine), or patches one; or if it builds a runtime and reads a private
  attribute (``x._name``, but not the core's ``_*_for_testing`` hooks). The
  reason is the first of these found;
* ``contract`` if not, and it builds a runtime through the public surface
  (:data:`ENTRY_POINTS`): it must pass on any runtime;
* ``host`` otherwise: it tests code that stays in Python (configuration, the
  CLI's parsing, adapters, sockets) without a runtime.

The list leaves out one thing: the ``host`` tests of the modules named
``test_*_vectors.py``, which check that committed vectors are what the Python
code answers. Every port adds one, at the same place in the list.

``python scripts/classify_tests.py --write`` writes ``daemon/tests/contract.toml``;
``--check`` (the default) fails if the committed file differs.
"""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "daemon" / "tests"
OUT = TESTS / "contract.toml"
#: The modules whose ``host`` tests aren't listed (see the module docs).
VECTOR_MODULES = "test_*_vectors.py"

#: The runtime's leaf modules: ported to Rust with the engine (ADR-011,
#: section 1 and phase 1), so a test that reaches into one tests Python code
#: that goes away.
LEAVES = frozenset(
    {
        "agentconnect.backoff",
        "agentconnect.directory_client",
        "agentconnect.identity",
        "agentconnect.limits",
        "agentconnect.policy",
        "agentconnect.relay",
        "agentconnect.schemas",
        "agentconnect.store",
    }
)
#: The public names a test builds or inspects a runtime with: the runtime
#: package's ``Runtime`` and ``AgentApi``, and the embedded SDK's host (the
#: SDK client alone may only attach to a daemon).
ENTRY_POINTS = frozenset(
    {
        ("agentconnect.runtime", "Runtime"),
        ("agentconnect.runtime", "AgentApi"),
        ("agentconnect_sdk.embedded", "EmbeddedHost"),
    }
)
#: The fixture that hands a contract test the runtime under test's public
#: surface (harness/src/agentconnect_harness/plugin.py).
RUNTIME_FIXTURE = "runtime_api"
#: Names from a runtime module that stay when the engine goes. ``Seeded`` is
#: part of the public test surface: ``Options`` takes it for deterministic keys
#: and ids, and a Rust runtime takes its seed the same way (ADR-011, section
#: 2). ``DaemonError`` is what a host's adapter gets for a refused send.
SEAMS = frozenset(
    {
        ("agentconnect.identity", "Seeded"),
        ("agentconnect.runtime.errors", "DaemonError"),
    }
)
#: The runtime over the Rust node: Python code that stays.
OVER_NODE = "agentconnect.runtime.node"
PATCHERS = frozenset({"setattr", "delattr", "setitem", "delitem"})


def internal_module(module: str) -> bool:
    if module == OVER_NODE:
        return False
    return module.startswith("agentconnect.runtime.") or module in LEAVES


@dataclass
class Module:
    path: Path
    tree: ast.Module
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)  # local -> (module, name)
    defs: dict[str, ast.AST] = field(default_factory=dict)
    fixtures: dict[str, ast.AST] = field(default_factory=dict)
    autouse: list[str] = field(default_factory=list)


def _fixture(node: ast.AST) -> tuple[bool, bool, str | None]:
    """Whether a def is a fixture, whether autouse, and its ``name=``."""
    if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        return False, False, None
    for d in node.decorator_list:
        call = d if isinstance(d, ast.Call) else None
        target = call.func if call is not None else d
        text = ast.unparse(target)
        if text.endswith("fixture"):
            autouse, name = False, None
            for kw in call.keywords if call is not None else []:
                if kw.arg == "autouse" and isinstance(kw.value, ast.Constant):
                    autouse = bool(kw.value.value)
                if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                    name = str(kw.value.value)
            return True, autouse, name
    return False, False, None


def _imports(m: Module) -> None:
    for node in ast.walk(m.tree):
        if isinstance(node, ast.ImportFrom) and node.module is not None and node.level == 0:
            for a in node.names:
                m.imports[a.asname or a.name] = (node.module, a.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.asname is not None:
                    m.imports[a.asname] = (a.name, "")
                else:
                    m.imports[a.name.split(".")[0]] = (a.name.split(".")[0], "")


def load(path: Path, source: str | None = None) -> Module:
    """A test module, read from ``path`` unless ``source`` is given."""
    text = path.read_text(encoding="utf-8") if source is None else source
    tree = ast.parse(text, filename=str(path))
    m = Module(path, tree)
    _imports(m)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            m.defs[node.name] = node
            is_fixture, autouse, name = _fixture(node)
            if is_fixture:
                m.fixtures[name or node.name] = node
                if autouse:
                    m.autouse.append(name or node.name)
        elif isinstance(node, ast.Assign | ast.AnnAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    m.defs[t.id] = node
    return m


def _root(expr: ast.AST) -> ast.AST:
    while isinstance(expr, ast.Attribute | ast.Subscript | ast.Call):
        expr = expr.func if isinstance(expr, ast.Call) else expr.value
    return expr


def _params(node: ast.AST) -> list[str]:
    if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        return []
    args = node.args
    return [a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]]


def _dotted(m: Module, node: ast.Attribute) -> str | None:
    """``agentconnect.runtime.engine.X`` written through ``import agentconnect``."""
    parts: list[str] = []
    expr: ast.AST = node
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if isinstance(expr, ast.Name) and expr.id in m.imports and not m.imports[expr.id][1]:
        return ".".join([m.imports[expr.id][0], *reversed(parts)])
    return None


def _finding(m: Module, node: ast.AST) -> str | None:
    """Why ``node`` makes a test Python-internal, if it does."""
    if isinstance(node, ast.Name) and node.id in m.imports:
        module, name = m.imports[node.id]
        if internal_module(module) and (module, name) not in SEAMS:
            return f"uses {name or module} from {module}"
    if isinstance(node, ast.Attribute):
        dotted = _dotted(m, node)
        if dotted is not None and any(
            internal_module(dotted.rsplit(".", i)[0]) for i in range(1, dotted.count(".") + 1)
        ):
            return f"uses {dotted}"
        attr = node.attr
        root = _root(node.value)
        # ``_*_for_testing`` is the core's test-only API (the ``test-hooks``
        # feature), not the runtime's insides.
        private = (
            attr.startswith("_")
            and not (attr.startswith("__") and attr.endswith("__"))
            and not attr.endswith("_for_testing")
        )
        if private and not (isinstance(root, ast.Name) and root.id in {"self", "cls"}):
            return f"reads private {ast.unparse(node)}"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        is_patch = node.func.attr in PATCHERS and ast.unparse(node.func.value) == "monkeypatch"
        if is_patch and node.args:
            target = node.args[0]
            if isinstance(target, ast.Constant) and isinstance(target.value, str):
                if internal_module(target.value.rsplit(".", 1)[0]) or target.value.startswith(
                    "agentconnect.runtime."
                ):
                    return f"patches {target.value}"
            else:
                inner = next(
                    (f for n in ast.walk(target) if (f := _finding(m, n)) is not None), None
                )
                if inner is not None:
                    return f"patches {ast.unparse(target)} ({inner})"
    return None


def _builds_runtime(m: Module, node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Name) and node.id in m.imports and m.imports[node.id] in ENTRY_POINTS
    )


def classify(m: Module, test: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, str]:
    seen: set[str] = set()
    todo: list[ast.AST] = [test]
    names = [*m.autouse, *_params(test)]
    builds = RUNTIME_FIXTURE in names
    private: str | None = None  # a private attribute: internal only with a runtime
    while todo or names:
        while names:
            n = names.pop()
            if n in seen:
                continue
            seen.add(n)
            target = m.fixtures.get(n) or m.defs.get(n)
            if target is not None:
                todo.append(target)
        if not todo:
            break
        body = todo.pop()
        names.extend(_params(body))
        for node in ast.walk(body):
            reason = _finding(m, node)
            if reason is not None and "reads private" not in reason:
                return "python_internal", reason
            private = private or reason
            builds = builds or _builds_runtime(m, node)
            if isinstance(node, ast.Name) and node.id not in seen:
                names.append(node.id)
    if builds and private is not None:
        return "python_internal", private
    return ("contract" if builds else "host"), ""


def tests_of(m: Module) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    out: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in m.tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith(
            "test_"
        ):
            out.append((node.name, node))
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            out.extend(
                (f"{node.name}::{f.name}", f)
                for f in node.body
                if isinstance(f, ast.FunctionDef | ast.AsyncFunctionDef)
                and f.name.startswith("test_")
            )
    return out


def listed(module: str, kind: str) -> bool:
    """Whether a test of ``kind`` in the module file ``module`` is written to
    the list: all but the ``host`` tests of a vector module."""
    return not (kind == "host" and fnmatchcase(module, VECTOR_MODULES))


def classification() -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {"contract": {}, "python_internal": {}, "host": {}}
    for path in sorted(TESTS.glob("test_*.py")):
        m = load(path)
        for name, test in tests_of(m):
            kind, reason = classify(m, test)
            if listed(path.name, kind):
                out[kind][f"{path.name}::{name}"] = reason
    return out


def render(c: dict[str, dict[str, str]]) -> str:
    def q(s: str) -> str:
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

    lines = [
        "# The tests in daemon/tests, classified for the runtime contract (ADR-011,",
        "# phase 0). Generated by scripts/classify_tests.py --write; don't edit.",
        "# contract: drives a runtime through its public surface, and must pass on",
        "# any runtime. python_internal: reaches into the Python runtime (the",
        "# reason is the first thing found). host: tests Python code that stays,",
        "# without a runtime; those of the test_*_vectors.py modules aren't listed.",
    ]
    for kind in ("contract", "python_internal", "host"):
        lines.append("")
        lines.append(f"[{kind}]")
        lines.extend(f"{q(test)} = {q(reason)}" for test, reason in sorted(c[kind].items()))
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    text = render(classification())
    if "--write" in argv:
        OUT.write_text(text, encoding="utf-8")
        return 0
    if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
        print(
            f"{OUT.relative_to(ROOT)} is out of date: run scripts/classify_tests.py --write",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
