"""The names of the files `scripts/gen_runtime_vectors.py` writes, without its
imports (the Python runtime, the native core), so that `scripts/check_manifest.py`
can ask for them where neither is installed.

`scripts/gen_runtime_vectors.py` holds its own files to this list, and
`daemon/tests/test_runtime_vectors.py` holds the list to the entries of
`testdata/` that name the generator.
"""

from __future__ import annotations

import ast
from pathlib import Path

# The files the generator itself writes. A new file takes a module in
# `runtime_vector_sections/` instead of a line here.
BUILTIN = frozenset(
    {
        "base64url.json",
        "runtime-bare.json",
        "runtime-config.json",
        "runtime-deliver.json",
        "runtime-effects.json",
        "runtime-emit.json",
        "runtime-envelopes.json",
        "runtime-events.json",
        "runtime-expire.json",
        "runtime-forget.json",
        "runtime-held.json",
        "runtime-inbound.json",
        "runtime-inbox.json",
        "runtime-journal.json",
        "runtime-json.json",
        "runtime-leaves.json",
        "runtime-log.json",
        "runtime-make.json",
        "runtime-notify.json",
        "runtime-policy.json",
        "runtime-queue.json",
        "runtime-receive.json",
        "runtime-retention.json",
        "runtime-safety-purge.json",
        "runtime-schemas.json",
        "runtime-settle.json",
        "runtime-store-schema.json",
        "runtime-violations.json",
    }
)


def section_files(sections: Path) -> list[str]:
    """The ``FILE`` of each module of ``sections`` (a name that starts with ``_``
    isn't one), read from its source: a literal string assigned to ``FILE``."""
    found: list[str] = []
    for path in sorted(sections.glob("*.py")):
        if path.name.startswith("_"):
            continue
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if (
                isinstance(node, ast.Assign)
                and [t.id for t in node.targets if isinstance(t, ast.Name)] == ["FILE"]
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                found.append(node.value.value)
                break
        else:
            msg = f'{path.name}: no `FILE = "runtime-<name>.json"`'
            raise ValueError(msg)
    return found


def output_names(sections: Path) -> set[str]:
    """Every file the generator writes: its own and its sections'."""
    files = section_files(sections)
    names = set(files) | BUILTIN
    if len(names) != len(files) + len(BUILTIN):
        msg = "a file is written twice"
        raise ValueError(msg)
    return names
