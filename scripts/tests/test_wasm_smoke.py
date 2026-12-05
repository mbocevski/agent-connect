"""runtime-wasm/tests/smoke.mjs loads the bindings from the directory it is
given, whatever form that path takes. `scripts/wasm.sh` passes
`${CARGO_TARGET_DIR:-target}/runtime-wasm/nodejs`: a bare relative path by
default, which Node's `require` would read as a package name."""

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SMOKE = REPO / "runtime-wasm" / "tests" / "smoke.mjs"

# Stands in for the wasm-bindgen output: two members, each its own identity.
STUB = """let n = 0;
exports.createGroup = () => {
  n += 1;
  const id = String(n).repeat(43);
  return JSON.stringify({ epoch: 0, members: 1, owner: `ac:v0:${id}`, group_id: `g${n}` });
};
"""

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="needs node")


def _bindings(root: Path) -> None:
    root.mkdir(parents=True)
    (root / "agentconnect_runtime_wasm.js").write_text(STUB, encoding="utf-8")
    (root / "agentconnect_runtime_wasm_bg.wasm").write_bytes(b"\0asm\1\0\0\0")


@pytest.mark.parametrize("form", ["bare", "dotted", "absolute"])
def test_smoke_loads_bindings_from_any_path(tmp_path: Path, form: str) -> None:
    _bindings(tmp_path / "target" / "runtime-wasm" / "nodejs")
    arg = {
        "bare": "target/runtime-wasm/nodejs",
        "dotted": "./target/runtime-wasm/nodejs",
        "absolute": str(tmp_path / "target" / "runtime-wasm" / "nodejs"),
    }[form]
    run = subprocess.run(
        ["node", str(SMOKE), arg, "1000000"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert "runtime-wasm:" in run.stdout
