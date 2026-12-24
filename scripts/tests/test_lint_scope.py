"""The `lint` job leaves out the code linters only for a pull request that
changes documents and nothing else, as the base branch's classifier sees it."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github" / "workflows" / "ci.yml"
HOOKS = REPO / ".pre-commit-config.yaml"
needs_tools = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("git", "bash", "python3")),
    reason="needs git, bash and python3",
)

# The hooks a documents-only pull request goes without.
SKIPPED = {
    "ruff-check",
    "ruff-format",
    "cargo-fmt",
    "cargo-clippy",
    "cargo-doc",
    "cargo-shear",
    "cargo-patch",
    "ty",
}


def _lint() -> str:
    text = CI.read_text(encoding="utf-8")
    return text.split("\n  lint:\n", 1)[1].split("\n  rust:\n", 1)[0]


def _script() -> str:
    match = re.search(r"^ {8}run: \|\n((?: {10}.*\n|\n)+)", _lint(), flags=re.M)
    assert match is not None
    assert "classify" in match.group(1)
    return "\n".join(line[10:] for line in match.group(1).splitlines())


def _clean_env() -> dict[str, str]:
    """Without the user's git configuration, which may ask to sign commits."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return env | {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=cwd,
        env=_clean_env(),
        check=True,
        capture_output=True,
    )


def _scope(
    tmp_path: Path,
    *changed: str,
    event: str = "pull_request",
    base_has_script: bool = True,
    base_ref: bool = True,
    forged: bool = False,
) -> subprocess.CompletedProcess[str]:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    (repo / "base.txt").write_text("base\n", encoding="utf-8")
    if base_has_script:
        shutil.copy(REPO / "scripts" / "changes.py", repo / "scripts" / "changes.py")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    if base_ref:
        _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    _git(repo, "switch", "-q", "-c", "pr")
    for name in changed:
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("edited\n", encoding="utf-8")
    if forged:
        (repo / "scripts" / "changes.py").write_text("print('run_rust=false')\n", "utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "pr")
    env = _clean_env() | {
        "EVENT": event,
        "BASE": "main",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
    }
    return subprocess.run(
        ["bash", "-e", "-c", _script()],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _code(tmp_path: Path, result: subprocess.CompletedProcess[str]) -> str:
    assert result.returncode == 0, result.stderr
    return (tmp_path / "output").read_text(encoding="utf-8").strip()


@needs_tools
def test_a_documents_only_pull_request_skips_the_code_linters(tmp_path: Path) -> None:
    result = _scope(tmp_path, "docs/groups.md", "SPEC.md", "changelog.d/x.fixed.md")
    assert _code(tmp_path, result) == "code=false"


@needs_tools
@pytest.mark.parametrize(
    "path",
    [
        "core/src/lib.rs",
        "daemon/x.py",
        "README.md",
        "docs/cli.md",
        ".pre-commit-config.yaml",
        "unplaced.bin",
    ],
)
def test_anything_else_beside_a_document_keeps_every_hook(tmp_path: Path, path: str) -> None:
    result = _scope(tmp_path, "docs/groups.md", path)
    assert _code(tmp_path, result) == "code=true"


@needs_tools
def test_a_push_keeps_every_hook(tmp_path: Path) -> None:
    result = _scope(tmp_path, "docs/groups.md", event="push")
    assert _code(tmp_path, result) == "code=true"


@needs_tools
def test_a_base_without_the_classifier_keeps_every_hook(tmp_path: Path) -> None:
    result = _scope(tmp_path, "docs/groups.md", base_has_script=False)
    assert _code(tmp_path, result) == "code=true"


@needs_tools
def test_an_empty_change_keeps_every_hook(tmp_path: Path) -> None:
    assert _code(tmp_path, _scope(tmp_path)) == "code=true"


@needs_tools
def test_the_pull_requests_own_classifier_does_not_decide(tmp_path: Path) -> None:
    result = _scope(tmp_path, "docs/groups.md", forged=True)
    assert _code(tmp_path, result) == "code=true"


@needs_tools
def test_a_missing_base_branch_fails_the_step(tmp_path: Path) -> None:
    result = _scope(tmp_path, "docs/groups.md", base_ref=False)
    assert result.returncode != 0
    assert not (tmp_path / "output").exists()


def test_the_skipped_hooks_exist_and_the_text_hooks_are_not_among_them() -> None:
    listed = re.search(r"code == 'false' && '([^']+)'", _lint())
    assert listed is not None
    skipped = set(listed.group(1).split(","))
    assert skipped == SKIPPED
    hooks = set(re.findall(r"^\s+- id: ([a-z0-9-]+)$", HOOKS.read_text("utf-8"), flags=re.M))
    assert skipped <= hooks
    assert {"rumdl-check", "lychee", "vale", "typos", "gitleaks", "no-tool-refs"} <= hooks - skipped


def test_only_the_sync_depends_on_the_scope() -> None:
    body = _lint()
    assert re.search(r"if: steps\.scope\.outputs\.code == 'true'\n\s+run: uv sync", body)
    assert body.count("if: steps.scope.outputs") == 1
    assert "needs:" not in body


def test_no_hook_that_still_runs_syncs_the_project() -> None:
    """A plain `uv run` in a hook would build the packages that the skipped
    `uv sync` step leaves out."""
    blocks = re.split(r"^\s+- id: ", HOOKS.read_text("utf-8"), flags=re.M)[1:]
    for block in blocks:
        name = block.split("\n", 1)[0]
        stages = re.search(r"stages: \[([^\]]*)\]", block)
        entry = re.search(r"entry: (.*)", block)
        if name in SKIPPED or entry is None or (stages and "pre-commit" not in stages[1]):
            continue
        if "uv run" in entry[1]:
            assert "uv run --no-project " in entry[1], name
