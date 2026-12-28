"""What the example page of the browser package is built with for its test
(``harness/browser/bundler``): from npm's registry at a digest, under an allowed
licence and with no script run."""

from __future__ import annotations

import json
import re
from pathlib import Path

BUNDLER = Path(__file__).resolve().parents[2] / "harness" / "browser" / "bundler"
# 0BSD, BSD without its conditions, is a helper's that is only for WebAssembly.
ALLOWED = re.compile(r"MIT|Apache-2\.0|BSD-[23]-Clause|0BSD")


def test_the_bundler_and_what_it_brings_are_pinned_and_allowed() -> None:
    packages = json.loads((BUNDLER / "package-lock.json").read_text())["packages"]
    installed = {path: found for path, found in packages.items() if path}
    assert "node_modules/@rspack/core" in installed
    for path, found in installed.items():
        assert ALLOWED.fullmatch(found["license"]), path
        assert not found.get("hasInstallScript"), path
        assert found["resolved"].startswith("https://registry.npmjs.org/"), path
        assert found["integrity"].startswith("sha512-"), path


def test_the_build_has_no_rule_for_the_package() -> None:
    """It would otherwise show less than an application's build does."""
    build = (BUNDLER / "build.mjs").read_text()
    assert "agentconnect" not in build
    assert not re.search(r"\b(rules|alias|experiments|plugins|resolve)\b", build)
