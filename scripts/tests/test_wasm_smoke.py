"""runtime-wasm/tests/smoke.mjs loads the bindings from the directory it is
given, whatever form that path takes. `scripts/wasm.sh` passes
`${CARGO_TARGET_DIR:-target}/runtime-wasm/nodejs`: a bare relative path by
default, which Node's `require` would read as a package name."""

import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SMOKE = REPO / "runtime-wasm" / "tests" / "smoke.mjs"

# Stands in for the wasm-bindgen output: what runtime-wasm/exports.json lists.
STUB = """const refuse = async () => {
  throw Object.assign(new Error("a member opens only in a dedicated worker"), { why: "settings" });
};
exports.openMember = refuse;
exports.deleteMember = refuse;
exports.onEnd = () => {};
exports.AgentHandle = class { free() {} call() {} };
exports.HumanHandle = class { free() {} call() {} };
exports.Opened = class {
  free() {} get identity() { return ""; } stop() {} takeAgent() {} takeHuman() {}
};
"""
# One function's type, that function, and the names it is exported by.
EXPORTS = (
    "openMember",
    "deleteMember",
    "onEnd",
    "__wbg_agenthandle_free",
    "__wbg_humanhandle_free",
    "__wbg_opened_free",
    "agenthandle_call",
    "humanhandle_call",
    "opened_identity",
    "opened_stop",
    "opened_takeAgent",
    "opened_takeHuman",
)


def _module(names: Sequence[str], text: str) -> bytes:
    """A .wasm file that exports a function by each of ``names`` and holds ``text``,
    in a section that means nothing."""
    entries = b"".join(bytes([len(n)]) + n.encode() + b"\0\0" for n in names)
    size = len(entries) + 1
    exports = b"\x07" + bytes([size & 0x7F | 0x80, size >> 7, len(names)]) + entries
    code = b"\x0a\4\1\2\0\x0b"
    custom = b"\0" + bytes([len(text) + 1, 0]) + text.encode()
    return b"\0asm\1\0\0\0" + b"\1\4\1\x60\0\0" + b"\3\2\1\0" + exports + code + custom


pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="needs node")


def _bindings(
    root: Path, *, more: str = "", exports: Sequence[str] = EXPORTS, text: str = "json_extract"
) -> None:
    root.mkdir(parents=True)
    (root / "agentconnect_runtime_wasm.js").write_text(STUB + more, encoding="utf-8")
    (root / "agentconnect_runtime_wasm_bg.wasm").write_bytes(_module(exports, text))


def _smoke(cwd: Path, bindings: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["node", str(SMOKE), bindings, "1000000"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("form", ["bare", "dotted", "absolute"])
def test_smoke_loads_bindings_from_any_path(tmp_path: Path, form: str) -> None:
    _bindings(tmp_path / "target" / "runtime-wasm" / "nodejs")
    arg = {
        "bare": "target/runtime-wasm/nodejs",
        "dotted": "./target/runtime-wasm/nodejs",
        "absolute": str(tmp_path / "target" / "runtime-wasm" / "nodejs"),
    }[form]
    run = _smoke(tmp_path, arg)
    assert run.returncode == 0, run.stderr
    assert "runtime-wasm:" in run.stdout


@pytest.mark.parametrize(
    ("more", "exports"),
    [
        ("exports.createGroup = () => {};", EXPORTS),
        ("exports.Opened.prototype.keys = () => {};", EXPORTS),
        ("exports.Opened.keys = () => {};", EXPORTS),
        ("delete exports.onEnd;", EXPORTS),
        ("", (*EXPORTS, "createGroup")),
        ("", EXPORTS[1:]),
    ],
    ids=["function", "method", "static", "missing", "in-the-file", "missing-in-the-file"],
)
def test_smoke_refuses_a_module_that_gives_out_something_else(
    tmp_path: Path, more: str, exports: Sequence[str]
) -> None:
    _bindings(tmp_path / "bindings", more=more, exports=exports)
    run = _smoke(tmp_path, "bindings")
    assert run.returncode != 0
    assert "AssertionError" in run.stderr


@pytest.mark.parametrize("text", ["json_extract fts5", "json_extract rtree", "nothing of SQLite"])
def test_smoke_refuses_a_module_with_other_parts_of_sqlite(tmp_path: Path, text: str) -> None:
    """An extension that nothing uses, or none of what is used: then the names
    of the extensions wouldn't be found either."""
    _bindings(tmp_path / "bindings", text=text)
    run = _smoke(tmp_path, "bindings")
    assert run.returncode != 0
    assert "AssertionError" in run.stderr
