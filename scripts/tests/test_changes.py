import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "changes", Path(__file__).resolve().parents[1] / "changes.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["changes"] = module
    spec.loader.exec_module(module)
    return module


ch = _load()
REPO = Path(__file__).resolve().parents[2]
JOBS = tuple(ch.JOB_GROUPS)


def ran(*paths: str, everything: bool = False) -> set[str]:
    out = ch.classify(paths, everything=everything)
    return {job for job in JOBS if out[f"run_{job}"] == "true"}


def test_docs_only_skips_every_expensive_job() -> None:
    assert (
        ran("docs/groups.md", "docs/MAP.toml", "styles/AgentConnect/Terms.yml", "SPEC.md") == set()
    )
    assert ran("CHANGELOG.md", "changelog.d/x.fixed.md", "TESTING.md", "LICENSE") == set()


def test_python_only() -> None:
    assert ran("daemon/src/agentconnect/cli.py", "sdk/python/tests/test_x.py") == {
        "python",
        "licences",
        "contract",
        "platforms",
        "integration",
    }
    assert ran("uv.lock") == ran("harness/src/x.py") - {"wasm"}


def test_rust_only_runs_the_python_job_too_but_not_the_licence_check() -> None:
    got = ran("relay/src/lib.rs")
    assert got == {"rust", "python", "contract", "platforms", "image", "integration", "wasm"}
    assert "licences" not in got
    assert ran("Cargo.lock") == got
    assert ran("core-py/src/lib.rs") == got
    assert ran("core/fuzz/Cargo.toml") == got
    assert ran("runtime/src/relay.rs") == got
    assert ran("runtime-wasm/src/browser.rs") == got


def test_the_browser_package_runs_the_job_that_builds_it() -> None:
    assert "wasm" in ran("sdk/web/src/index.ts")
    assert "wasm" in ran("sdk/web/package-lock.json")
    assert "python" in ran("sdk/web/package.json")  # scripts/tests/test_npm_release.py
    assert "rust" not in ran("sdk/web/src/index.ts")
    assert "wasm" not in ran("sdk/webhooks.md")


def test_the_browser_build_runs_for_rust_and_the_harness() -> None:
    assert "wasm" in ran("core/src/group.rs")
    # It runs the harness's scenarios on a browser member; `just test` skips them.
    assert "wasm" in ran("harness/tests/test_scenarios.py")
    assert "wasm" in ran("harness/src/agentconnect_harness/plugin.py")
    assert "wasm" not in ran("daemon/src/agentconnect/cli.py")
    assert "wasm" not in ran("docs/adr/011-runtime-in-rust.md")


def test_testdata_runs_both_languages() -> None:
    got = ran("testdata/MANIFEST.json")
    assert {"rust", "python", "contract", "licences"} <= got
    assert "image" in got  # via rust: the images build the core


def test_images_only() -> None:
    assert ran(".dockerignore") == {"image", "integration"}
    assert ran("web/static/invite.css") >= {"image", "rust"}


def test_a_ci_change_runs_everything() -> None:
    for path in (
        ".github/workflows/ci.yml",
        "scripts/changes.py",
        "justfile",
        "rust-toolchain.toml",
        "coverage-baseline.json",
        ".pre-commit-config.yaml",
    ):
        assert ran(path) == set(JOBS), path


def test_a_pull_request_that_edits_the_classifier_runs_everything() -> None:
    # Whatever else it touches, and whether it is the script or its tests.
    assert ran("docs/api.md", "scripts/changes.py") == set(JOBS)
    assert ran("docs/groups.md", "scripts/tests/test_changes.py") == set(JOBS)


def test_generated_reference_docs_run_the_test_that_keeps_them_in_sync() -> None:
    # A hand edit of a generated section must reach test_gen_reference (python).
    for path in sorted(ch.GENERATED_DOCS):
        assert {"python", "licences"} <= ran(path), path
        assert "rust" not in ran(path), path
    assert ran("docs/groups.md") == set()


def test_the_generated_docs_are_the_ones_gen_reference_writes() -> None:
    source = (REPO / "scripts/gen_reference.py").read_text(encoding="utf-8")
    written = set(re.findall(r'Section\("[a-z-]+", "(docs/[a-z-]+\.md)"', source))
    assert written == set(ch.GENERATED_DOCS)


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize(
    "name",
    ["docs/r\u00e9.md", 'docs/a"b.md', "docs/tab\tx.md", "docs/back\\slash.md", "r\u00e9.md"],
    ids=["non-ascii", "quote", "tab", "backslash", "root"],
)
def test_a_path_git_lists_in_quotes_runs_everything(tmp_path: Path, name: str) -> None:
    """`git diff --name-only` puts such a path in quotes, so no rule places it:
    a document with an unusual name is tested as code, never the other way round."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*args: str) -> str:
        done = subprocess.run(
            ["git", *args], cwd=tmp_path, env=env, check=True, capture_output=True, text=True
        )
        return done.stdout

    git("init", "-q")
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text("x\n", encoding="utf-8")
    git("add", "-A")
    listed = git("diff", "--cached", "--no-renames", "--name-only").splitlines()
    assert len(listed) == 1
    assert listed[0].startswith('"')
    assert ran(*listed) == set(JOBS)


@pytest.mark.parametrize(
    "path",
    [" docs/x.py", " docs/notes.md", "docs /notes.md", " pyproject.toml", "\tdocs/notes.md"],
    ids=["code-in-a-spaced-dir", "doc-in-a-spaced-dir", "dir-ends-in-space", "root", "tab"],
)
def test_a_path_is_placed_as_it_is_spaces_and_all(path: str) -> None:
    """` docs/x.py` is in a directory called ` docs`, which no rule places: it is
    not `docs/x.py`, and a change to it is not documents only."""
    assert ch.groups_of(path) is None
    assert ran(path) == set(JOBS)
    assert ch.classify([path])["unknown"] == "true"


def test_classify_reads_each_line_as_a_path_without_trimming_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO("docs/api.md\n docs/x.py\n"))
    assert ch.main(["classify"]) == 0
    out = dict(line.split("=", 1) for line in capsys.readouterr().out.splitlines())
    assert out["unknown"] == "true"
    assert {out[f"run_{job}"] for job in JOBS} == {"true"}
    # And without the odd one: documents and the python job, as before.
    monkeypatch.setattr(sys, "stdin", io.StringIO("docs/api.md\n\n"))
    assert ch.main(["classify"]) == 0
    out = dict(line.split("=", 1) for line in capsys.readouterr().out.splitlines())
    assert out["unknown"] == "false"


def test_classify_doesnt_drop_a_line_of_spaces_before_placing_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Through `main`, as CI calls it: a line of spaces is a path no rule places,
    not a blank line to skip, so a document beside it isn't documents only."""
    monkeypatch.setattr(sys, "stdin", io.StringIO("   \ndocs/a.md\n"))
    assert ch.main(["classify"]) == 0
    out = dict(line.split("=", 1) for line in capsys.readouterr().out.splitlines())
    assert out["unknown"] == "true"
    assert {out[f"run_{job}"] for job in JOBS} == {"true"}


def test_an_unknown_path_runs_everything() -> None:
    assert ran("brand-new-dir/file.txt") == set(JOBS)
    assert ran("docs/api.md", "mystery") == set(JOBS)
    assert ch.classify(["mystery"])["unknown"] == "true"
    assert ch.classify(["docs/api.md"])["unknown"] == "false"


def test_a_root_file_the_rules_do_not_name_is_unknown() -> None:
    assert ch.groups_of("Makefile") is None
    assert ch.groups_of(".github") is None  # a bare name, not a directory entry


def test_markdown_inside_a_component_belongs_to_it() -> None:
    # directory/README.md is documented as the theming interface and read by
    # tests; the harness reads the root README.
    assert ch.groups_of("directory/README.md") == {"rust"}
    assert ch.groups_of("harness/README.md") == {"python", "harness"}
    assert ch.groups_of("README.md") == {"docs", "python"}
    assert "python" in ran("README.md")
    assert "rust" not in ran("README.md")


def test_a_mixed_change_unions_the_groups() -> None:
    assert ran("docs/api.md", "daemon/src/x.py") == ran("daemon/src/x.py")
    assert ran("daemon/src/x.py", "relay/src/lib.rs") == ran("daemon/src/x.py") | ran(
        "relay/src/lib.rs"
    )


def test_both_paths_of_a_rename_count() -> None:
    # `git diff --no-renames` lists the old and the new path.
    assert "rust" in ran("docs/relay.md", "relay/relay.md")


def test_nothing_changed_runs_nothing() -> None:
    assert ran() == set()
    assert ran("", "") == set()


def test_a_path_made_of_spaces_is_a_path_no_rule_places() -> None:
    """Not a blank line: git lists paths, and a file can be called that."""
    assert ran("  ") == set(JOBS)


def test_all_runs_everything_even_with_docs_only_paths() -> None:
    assert ran("docs/api.md", everything=True) == set(JOBS)
    assert ran(everything=True) == set(JOBS)


# --- macOS on a pull request ---

WORKFLOW_PATHS = (
    ".github/workflows/ci.yml",
    ".github/actions/scan-image/action.yml",
    ".github/required-checks.txt",
    ".github/x",
)
OTHER_PATHS = (
    "core/src/lib.rs",
    "daemon/agentconnect/cli.py",
    "docs/api.md",
    "scripts/changes.py",
    "justfile",
    ".github",
    ".githubx/workflows/ci.yml",
    "docs/.github/workflows/ci.yml",
    " .github/workflows/ci.yml",
    "no-rule-places-this",
)


@pytest.mark.parametrize("path", WORKFLOW_PATHS)
def test_a_change_under_dot_github_asks_for_macos_on_the_pull_request(path: str) -> None:
    """Such a pull request can't go in a batch, whose run would test it on
    macOS, so its own run has to."""
    assert ch.classify([path])["platform_macos"] == "true"
    assert ch.classify(["docs/api.md", path, "core/src/lib.rs"])["platform_macos"] == "true"


@pytest.mark.parametrize("path", OTHER_PATHS)
def test_no_other_change_asks_for_macos_on_the_pull_request(path: str) -> None:
    out = ch.classify([path])
    assert out["platform_macos"] == "false"
    assert ch.classify([])["platform_macos"] == "false"


def test_a_run_of_everything_includes_macos() -> None:
    assert ch.classify(["docs/api.md"], everything=True)["platform_macos"] == "true"
    assert ch.classify([], everything=True)["platform_macos"] == "true"


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("path", WORKFLOW_PATHS + OTHER_PATHS)
def test_the_rule_is_the_one_that_keeps_a_pull_request_out_of_a_batch(path: str) -> None:
    """scripts/merge-train.sh refuses a batch a pull request whose changes
    include a path under .github/. The two have to agree: what a batch won't
    test on macOS, the pull request's own run does."""
    train = (REPO / "scripts" / "merge-train.sh").read_text(encoding="utf-8")
    rule = '[[ "$path" != .github/* ]] || workflow=1'
    assert rule in train
    refused = subprocess.run(
        ["bash", "-c", f'workflow=0; path="$1"; {rule}; echo "$workflow"', "bash", path],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert (refused == "1") == (ch.classify([path])["platform_macos"] == "true")


def test_group_outputs() -> None:
    out = ch.classify(["relay/src/lib.rs", "docs/x.md"])
    assert (out["rust"], out["python"], out["docs"], out["ci"]) == (
        "true",
        "false",
        "true",
        "false",
    )
    out = ch.classify(["justfile"])
    assert {out[g] for g in ch.GROUPS} == {"true"}


def test_classify_main_prints_github_outputs(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO("docs/api.md\n"))
    assert ch.main(["classify"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "run_rust=false" in lines
    assert "docs=true" in lines
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert ch.main(["classify", "--all"]) == 0
    assert "run_rust=true" in capsys.readouterr().out.splitlines()
    assert ch.main(["nonsense"]) == 2


# --- the ci-ok gate ---


def _needs(flags: dict[str, str] | None = None, /, **results: str) -> dict[str, dict[str, Any]]:
    base = {
        "changes": "success",
        "lint": "success",
        "rust": "success",
        "python": "success",
        "quick-checks": "success",
    }
    base.update(results)
    outputs = {f"run_{job}": "true" for job in JOBS} | {
        f"run_{job}": value for job, value in (flags or {}).items()
    }
    needs: dict[str, dict[str, Any]] = {
        job: {"result": r, "outputs": {}} for job, r in base.items()
    }
    needs["changes"]["outputs"] = outputs
    return needs


def test_gate_passes_when_everything_ran_and_passed() -> None:
    assert ch.gate(_needs(), "pull_request") == []


def test_gate_accepts_a_skip_the_classifier_asked_for() -> None:
    needs = _needs(
        {"rust": "false", "python": "false", "licences": "false", "contract": "false"},
        rust="skipped",
        python="skipped",
        licences="skipped",
        contract="skipped",
    )
    assert ch.gate(needs, "pull_request") == []


def test_gate_refuses_a_skip_the_classifier_did_not_ask_for() -> None:
    # `rust` was meant to run (flag true) but was skipped: a failed dependency.
    problems = ch.gate(_needs(rust="skipped"), "pull_request")
    assert len(problems) == 1
    assert problems[0].startswith("rust was skipped")


def test_gate_refuses_when_changes_failed() -> None:
    # Every dependent is then skipped, with no flags to excuse it.
    needs = _needs(changes="failure", rust="skipped", python="skipped")
    needs["changes"]["outputs"] = {}
    problems = ch.gate(needs, "pull_request")
    assert len(problems) == 1
    assert problems[0].startswith("changes did not succeed")
    assert ch.gate({}, "pull_request")


@pytest.mark.parametrize("result", ["failure", "cancelled"])
def test_gate_refuses_a_failed_or_cancelled_job(result: str) -> None:
    assert ch.gate(_needs(lint=result), "pull_request") == [f"lint: {result}"]


def test_gate_refuses_a_failure_even_when_its_flag_is_false() -> None:
    needs = _needs({"rust": "false"}, rust="failure")
    assert ch.gate(needs, "pull_request") == ["rust: failure"]


def test_quick_checks_may_not_be_skipped_or_fail() -> None:
    """The licences, contract, changelog, docs and hygiene checks are steps of
    one job that always runs: it can't be excused, and a failed step fails it."""
    for event in ("push", "pull_request"):
        assert ch.gate(_needs(), event) == []
        assert ch.gate(_needs(**{"quick-checks": "failure"}), event) == ["quick-checks: failure"]
        assert ch.gate(_needs(**{"quick-checks": "skipped"}), event) == [
            "quick-checks was skipped but nothing excused it (a failed dependency?)"
        ]


def test_always_running_jobs_may_never_be_skipped() -> None:
    assert ch.gate(_needs(lint="skipped"), "push") == [
        "lint was skipped but nothing excused it (a failed dependency?)"
    ]


def test_gate_main(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("NEEDS", json.dumps(_needs()))
    monkeypatch.setenv("EVENT", "pull_request")
    assert ch.main(["gate"]) == 0
    monkeypatch.setenv("NEEDS", json.dumps(_needs(lint="failure")))
    assert ch.main(["gate"]) == 1
    assert "ci-ok: lint: failure" in capsys.readouterr().err


# --- the workflow and the classifier agree ---


def _jobs(text: str) -> dict[str, str]:
    """The text of each top-level job of a workflow file."""
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z][a-z-]*):\n", body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


# Filtered checks that are steps of the always-running `quick-checks` job.
FOLDED = {"licences": "quick-checks", "contract": "quick-checks", "wasm": "quick-checks"}
# Filtered jobs that also wait for `lint` (the heavy, non-required ones).
AFTER_LINT = {"platforms", "image", "integration"}


def test_every_filtered_job_in_ci_yml_uses_its_own_flag() -> None:
    jobs = _jobs((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    for job in JOBS:
        if job in FOLDED:
            body = jobs[FOLDED[job]]
            assert f"needs.changes.outputs.run_{job} == 'true'" in body, job
            assert "!cancelled()" in body, job
            continue
        assert job in jobs, f"{job} is classified but not in ci.yml"
        needs = "[changes, lint]" if job in AFTER_LINT else "changes"
        assert f"needs: {needs}" in jobs[job], job
        assert f"if: needs.changes.outputs.run_{job} == 'true'" in jobs[job], job
    for job, body in jobs.items():
        flags = set(re.findall(r"needs\.changes\.outputs\.run_([a-z]+)", body))
        if job == "changes":
            continue
        own = {name for name, host in FOLDED.items() if host == job} or {job}
        assert flags <= own, f"{job} reads another job's flag: {flags}"
        expected = job in JOBS or any(host == job for host in FOLDED.values())
        assert expected == bool(flags), f"{job}: classified and filtered disagree"


def test_changes_exports_every_flag_and_ci_ok_waits_for_it() -> None:
    jobs = _jobs((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    exported = set(re.findall(r"^\s+run_([a-z]+):", jobs["changes"], flags=re.M))
    assert exported == set(JOBS)
    assert "quick-checks" in jobs
    needs = re.search(r"needs: \[([^\]]*)\]", jobs["ci-ok"])
    assert needs is not None
    gated = {name.strip() for name in needs.group(1).split(",")}
    assert "changes" in gated
    # Every filtered job that is a required one must be gated, the folded
    # checks through the job that runs them.
    assert {"lint", "rust", "python", "quick-checks"} <= gated
    assert not set(FOLDED) & gated


def test_the_workflow_feeds_the_gate_the_needs_context() -> None:
    text = (REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "NEEDS: ${{ toJSON(needs) }}" in text


def test_neither_job_runs_pull_request_code_on_a_pull_request() -> None:
    jobs = _jobs((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    for name in ("changes", "ci-ok"):
        body = jobs[name]
        assert 'git show "origin/$BASE:scripts/changes.py"' in body, name
        assert 'git ls-tree --name-only "origin/$BASE" -- scripts/changes.py' in body, name
        assert "fetch-depth: 0" in body, name
        assert "set -euo pipefail" in body, name
    # The checked-out copy is never classified with; `ci-ok` runs it only on a push.
    assert "scripts/changes.py classify" not in jobs["changes"]
    assert len(re.findall(r"python3 scripts/changes\.py", jobs["ci-ok"])) == 1


def _step(job: str, marker: str) -> str:
    """The `run:` script of the step of `job` that contains `marker`."""
    text = (REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    match = re.search(r"^ {8}run: \|\n((?: {10}.*\n|\n)+)", _jobs(text)[job], flags=re.M)
    assert match is not None
    assert marker in match.group(1)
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


# A pull request's own copy of the script: it records that it ran, says that
# nothing needs to run, and passes any gate.
FORGED = (
    "import os, pathlib, sys\n"
    "pathlib.Path(os.environ['SENTINEL']).write_text('ran')\n"
    "sys.stdin.read()\n"
    "for job in ('rust', 'python', 'licences', 'contract', 'platforms', 'image', 'integration'):\n"
    "    print(f'run_{job}=false')\n"
    "sys.exit(0)\n"
)


def _repo(
    tmp_path: Path, *, base_has_script: bool, pr: str = "forged", base_ref: bool = True
) -> Path:
    """A checkout of a pull request. `pr` is what it does to scripts/changes.py:
    "forged" replaces it, "deleted" removes it, "added" adds the real one."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "docs").mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "docs" / "groups.md").write_text("base\n", encoding="utf-8")
    script = repo / "scripts" / "changes.py"
    if base_has_script:
        shutil.copy(REPO / "scripts" / "changes.py", script)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    if base_ref:
        _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    _git(repo, "switch", "-q", "-c", "pr")
    if pr == "forged":
        script.write_text(FORGED, encoding="utf-8")
    elif pr == "deleted":
        script.unlink()
    else:
        shutil.copy(REPO / "scripts" / "changes.py", script)
    (repo / "docs" / "groups.md").write_text("edited\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "pr")
    return repo


def _run(  # noqa: PLR0913
    repo: Path,
    job: str,
    marker: str,
    event: str = "pull_request",
    needs: str = "",
    *,
    ref: str = "",
) -> subprocess.CompletedProcess[str]:
    tmp = repo.parent
    env = _clean_env() | {
        "EVENT": event,
        "BASE": "main",
        "RUNNER_TEMP": str(tmp),
        "GITHUB_OUTPUT": str(tmp / "output"),
        "SENTINEL": str(tmp / "pr-code-ran"),
        "NEEDS": needs,
        "GITHUB_REF": ref,
    }
    return subprocess.run(
        ["bash", "-e", "-c", _step(job, marker)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _flags(repo: Path) -> dict[str, str]:
    out = repo.parent / "output"
    return dict(line.split("=", 1) for line in out.read_text("utf-8").splitlines())


def _ran_pr_code(repo: Path) -> bool:
    return (repo.parent / "pr-code-ran").exists()


def _all_run(flags: dict[str, str]) -> bool:
    return {flags[f"run_{job}"] for job in JOBS} == {"true"}


def test_a_forged_classifier_in_the_pull_request_is_not_the_one_that_runs(tmp_path: Path) -> None:
    repo = _repo(tmp_path, base_has_script=True)
    result = _run(repo, "changes", "classify")
    assert result.returncode == 0, result.stderr
    assert _all_run(_flags(repo))  # the base's classifier saw a change to scripts/
    assert not _ran_pr_code(repo)


def test_a_pull_request_that_deletes_the_script_still_runs_everything(tmp_path: Path) -> None:
    repo = _repo(tmp_path, base_has_script=True, pr="deleted")
    result = _run(repo, "changes", "classify")
    assert result.returncode == 0, result.stderr
    assert _all_run(_flags(repo))
    assert not _ran_pr_code(repo)


def test_the_pull_request_that_adds_the_script_runs_everything_without_running_it(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path, base_has_script=False)
    result = _run(repo, "changes", "classify")
    assert result.returncode == 0, result.stderr
    assert _all_run(_flags(repo))
    assert not _ran_pr_code(repo)


def test_a_missing_base_branch_fails_the_step_instead_of_running_everything(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path, base_has_script=True, base_ref=False)
    result = _run(repo, "changes", "classify")
    assert result.returncode != 0
    assert not (tmp_path / "output").exists()
    assert not _ran_pr_code(repo)


def test_a_push_runs_everything_without_running_the_checked_out_script(tmp_path: Path) -> None:
    repo = _repo(tmp_path, base_has_script=True)
    result = _run(repo, "changes", "classify", event="push")
    assert result.returncode == 0, result.stderr
    assert _all_run(_flags(repo))
    assert not _ran_pr_code(repo)


def _needs_json(**results: str) -> str:
    return json.dumps(_needs(**results))


def test_ci_ok_gates_with_the_base_branches_script(tmp_path: Path) -> None:
    repo = _repo(tmp_path, base_has_script=True)  # the PR's copy passes any gate
    failing = _run(repo, "ci-ok", "gate", needs=_needs_json(rust="failure"))
    assert failing.returncode != 0
    assert "rust: failure" in failing.stderr
    # A skip the classifier did not ask for (every flag is true here).
    skipped = _run(repo, "ci-ok", "gate", needs=_needs_json(python="skipped"))
    assert skipped.returncode != 0
    assert _run(repo, "ci-ok", "gate", needs=_needs_json()).returncode == 0
    assert not _ran_pr_code(repo)


def test_ci_ok_is_strict_when_the_base_has_no_script(tmp_path: Path) -> None:
    repo = _repo(tmp_path, base_has_script=False)
    assert _run(repo, "ci-ok", "gate", needs=_needs_json()).returncode == 0
    for results in ({"rust": "failure"}, {"python": "skipped"}, {"hygiene": "cancelled"}):
        assert _run(repo, "ci-ok", "gate", needs=_needs_json(**results)).returncode != 0, results
    assert not _ran_pr_code(repo)


def test_ci_ok_fails_when_the_base_branch_is_missing(tmp_path: Path) -> None:
    repo = _repo(tmp_path, base_has_script=True, base_ref=False)
    assert _run(repo, "ci-ok", "gate", needs=_needs_json()).returncode != 0
    assert not _ran_pr_code(repo)


def test_ci_ok_on_a_train_branch_gates_with_mains_script(tmp_path: Path) -> None:
    """A train branch carries pull requests' code: its own copy passes any gate."""
    repo = _repo(tmp_path, base_has_script=True)
    train = "refs/heads/train/20260101-000000-1"
    failing = _run(
        repo, "ci-ok", "gate", event="push", needs=_needs_json(rust="failure"), ref=train
    )
    assert failing.returncode != 0
    assert "rust: failure" in failing.stderr
    assert _run(repo, "ci-ok", "gate", event="push", needs=_needs_json(), ref=train).returncode == 0
    assert not _ran_pr_code(repo)


def test_ci_ok_on_a_push_runs_the_gate_on_main(tmp_path: Path) -> None:
    repo = _repo(tmp_path, base_has_script=True, pr="added")
    assert _run(repo, "ci-ok", "gate", event="push", needs=_needs_json()).returncode == 0
    assert _run(repo, "ci-ok", "gate", event="push", needs=_needs_json(lint="failure")).returncode
