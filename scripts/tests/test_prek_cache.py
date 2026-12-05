"""Only runs on main save the hook environments."""

from __future__ import annotations

from pathlib import Path

CI = (Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml").read_text("utf-8")


def _lint() -> str:
    return CI.split("\n  lint:\n", 1)[1].split("\n  rust:\n", 1)[0]


def test_every_run_restores_and_only_main_saves() -> None:
    body = _lint()
    assert "uses: actions/cache@" not in body
    assert body.count("uses: actions/cache/restore@") == 1
    assert (
        "- if: github.ref == 'refs/heads/main' && steps.prek-cache.outputs.cache-hit != 'true'\n"
        "        uses: actions/cache/save@" in body
    )
    assert body.index("prek run --config .prek-ci.yaml --all-files") < body.index(
        "uses: actions/cache/save@"
    )


def test_both_steps_name_the_same_cache() -> None:
    body = _lint()
    key = "key: prek-${{ runner.os }}-${{ hashFiles('.pre-commit-config.yaml') }}\n"
    assert body.count(key) == 2
    assert body.count("path: ~/.cache/prek\n") == 2
