"""A train branch's CI run: what starts it and what it may not do.

`just merge-train --batch` pushes `train/<name>`, a batch of pull requests on top
of main, and `ci.yml` runs every job on it. That run has a pull request's
permissions and leaves nothing behind: no cache, no scan results, no image."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
CI = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
TRAIN = "startsWith(github.ref, 'refs/heads/train/')"


def test_ci_runs_on_a_push_to_a_train_branch() -> None:
    assert '  push:\n    branches: [main, "train/**", "release/*"]\n' in CI


def test_ci_runs_on_a_push_to_a_release_branch_with_every_job() -> None:
    """The merge of the release PR is that push. Its run is the one the tag
    needs: not a pull request's, so `changes` runs everything and the macOS
    job is in it."""
    assert '"release/*"' in CI
    job = _job("changes")
    assert 'if [ "$EVENT" != pull_request ]; then\n            everything\n' in job
    assert "github.event_name != 'pull_request' ||" in _job("platforms")


def test_a_release_branch_run_is_not_cancelled() -> None:
    assert (
        "  cancel-in-progress: ${{ github.ref != 'refs/heads/main' && !"
        + TRAIN
        + " && !startsWith(github.ref, 'refs/heads/release/') }}\n"
    ) in CI


def test_no_other_workflow_runs_on_a_train_branch() -> None:
    """A push trigger elsewhere names its branches, and none of them is a train's."""
    for path in sorted(WORKFLOWS.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        if path.name == "ci.yml":
            continue
        assert '"train/' not in text, path.name
        assert '"release/' not in text, path.name
        for match in re.finditer(r"^  push:\n((?:    .*\n)*)", text, flags=re.M):
            assert "branches: [main]" in match.group(1) or "tags:" in match.group(1), path.name


def test_a_train_run_is_never_cancelled_by_another() -> None:
    assert "  group: ci-${{ github.ref }}\n" in CI
    assert ("  cancel-in-progress: ${{ github.ref != 'refs/heads/main' && !" + TRAIN + " && ") in CI


def test_the_run_has_read_only_permissions_unless_a_job_says_otherwise() -> None:
    assert "\npermissions:\n  contents: read\n\n" in CI
    # The jobs that ask for more: reading the PR's labels, and the image scan's
    # upload, which a train run doesn't do (below).
    asked = re.findall(r"^      ([a-z-]+): (write|read)$", CI, flags=re.M)
    assert sorted(set(asked)) == [
        ("contents", "read"),
        ("pull-requests", "read"),
        ("security-events", "write"),
    ]
    assert "id-token" not in CI
    assert "packages:" not in CI


def test_a_train_run_uploads_no_scan_results() -> None:
    (upload,) = re.findall(r"^          upload: (.*)$", CI, flags=re.M)
    assert upload.startswith("${{ (github.event_name != 'pull_request' && !" + TRAIN + ") || ")


def test_a_train_run_pushes_no_image() -> None:
    assert "--push" not in CI
    assert "docker push" not in CI
    assert "docker login" not in CI


def test_a_train_run_saves_no_cache() -> None:
    """Rust and hook caches are saved on main alone (test_rust_cache.py,
    test_prek_cache.py); uv's is told not to on a train branch."""
    for path in (WORKFLOWS / "ci.yml", WORKFLOWS / "platform-tests.yml"):
        steps = re.split(r"^(?= {6}- )", path.read_text(encoding="utf-8"), flags=re.M)
        caching = [s for s in steps if "enable-cache: true" in s]
        assert caching, path.name
        for step in caching:
            assert "save-cache: ${{ !" + TRAIN + " }}" in step, f"{path.name}: {step}"


def test_mains_gate_judges_a_train_branch() -> None:
    """The batch carries pull requests' code, scripts/changes.py included."""
    gate = CI[CI.index("  ci-ok:") :]
    train = gate.index('[[ "$GITHUB_REF" == refs/heads/train/* ]]')
    own = gate.index("python3 scripts/changes.py gate")
    assert train < own
    assert 'git show "origin/main:scripts/changes.py"' in gate[train:own]


# -- the train's tests under bash 3.2 -------------------------------------------------

SCRIPTS = WORKFLOWS.parents[1] / "scripts"
TRAIN_TESTS = ("test_merge_train.py", "test_merge_train_direct.py", "test_merge_train_batch.py")
# The suite lock's script is written for bash 3.2 as well. Its tests run on
# macOS too, but nearly all of them need `flock`, which macOS doesn't have.
LOCK_TESTS = ("test_suite_lock.py",)
TOOLS = ("git", "jq", "bash", "python3", "uv", "flock")


def _jobs() -> dict[str, str]:
    body = CI.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z][a-z0-9-]*):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def _job(name: str) -> str:
    return _jobs()[name]


def test_the_train_tests_run_under_bash_3_2_in_a_job_of_their_own() -> None:
    job = _job("train-tests")
    assert "    runs-on: ubuntu-24.04\n" in job
    assert (
        '      - run: docker run --rm --volume "$PWD:/src:ro" '
        '"$(cat scripts/train-tests-bash32.image)" sh /src/scripts/train-tests-bash32.sh\n'
    ) in job


def test_that_job_always_runs_and_the_required_check_waits_for_it() -> None:
    """Skipped on macOS, these tests are covered here alone: a pull request can't
    merge without them."""
    job = _job("train-tests")
    assert not re.search(r"^    (if|needs|continue-on-error):", job, flags=re.M)
    (needs,) = re.findall(r"^    needs: \[(.*)\]$", _job("ci-ok"), flags=re.M)
    assert "train-tests" in [name.strip() for name in needs.split(",")]


def test_the_container_sees_the_checkout_read_only_and_gets_no_token() -> None:
    job = _job("train-tests")
    assert ":/src:ro" in job
    assert "persist-credentials: false" in job
    for leak in ("GH_TOKEN", "GITHUB_TOKEN", "secrets.", "--env", " -e ", "permissions:"):
        assert leak not in job


def test_the_image_is_the_official_bash_3_2_pinned_by_digest() -> None:
    image = (SCRIPTS / "train-tests-bash32.image").read_text(encoding="utf-8").strip()
    assert re.fullmatch(r"bash:3\.2\.\d+@sha256:[0-9a-f]{64}", image)


def test_the_script_runs_exactly_the_train_and_lock_test_files_and_checks_the_bash() -> None:
    text = (SCRIPTS / "train-tests-bash32.sh").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert sorted(re.findall(r"scripts/tests/(test_\w+\.py)", code)) == sorted(
        TRAIN_TESTS + LOCK_TESTS
    )
    assert "set -eu" in code
    assert "3.2.*)" in code
    # After pytest, and not replaced by it: the report decides.
    assert code.index("python3 -m pytest") < code.index(
        'python3 scripts/junit_all_ran.py "$report"'
    )
    assert "exec " not in code


def _run_the_script(tmp_path: Path, without: str | None = None) -> subprocess.CompletedProcess[str]:
    """The script on this machine, with only the tools it names on PATH, less one."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in (*TOOLS, "dirname", "mktemp"):
        target = shutil.which(tool)
        assert target is not None, tool
        if tool != without:
            (bin_dir / tool).symlink_to(target)
    sh = shutil.which("sh")
    assert sh is not None
    return subprocess.run(
        [sh, str(SCRIPTS / "train-tests-bash32.sh")],
        env={"PATH": str(bin_dir), "TMPDIR": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )


needs_the_tools = pytest.mark.skipif(
    not all(shutil.which(t) for t in (*TOOLS, "sh")),
    reason="needs git, jq, bash, python3, uv, flock and sh",
)


@needs_the_tools
@pytest.mark.parametrize("tool", TOOLS)
def test_a_missing_tool_fails_the_job_before_any_test_is_skipped(tmp_path: Path, tool: str) -> None:
    """Without one of them a test file skips its tests, pytest exits 0, and the
    required check would be green with those not run. `flock` is among them:
    the lock's tests skip themselves without it."""
    result = _run_the_script(tmp_path, without=tool)
    assert result.returncode == 1
    assert f"train-tests: {tool} is missing" in result.stderr
    assert "would be skipped" in result.stderr
    assert "passed" not in result.stdout
    assert "skipped" not in result.stdout


@needs_the_tools
def test_a_bash_that_isnt_3_2_fails_the_job_before_any_test_runs(tmp_path: Path) -> None:
    version = subprocess.run(
        ["bash", "-c", "echo $BASH_VERSION"], capture_output=True, text=True, check=True
    ).stdout.strip()
    if version.startswith("3.2."):
        pytest.skip("this machine's bash is 3.2: the script would run the tests")
    result = _run_the_script(tmp_path)
    assert result.returncode == 1
    assert f"is bash {version}, not 3.2" in result.stderr
    assert "passed" not in result.stdout


def test_the_three_train_files_are_skipped_on_macos_and_nothing_else_is() -> None:
    tests = SCRIPTS / "tests"
    skipping = sorted(
        path.name
        for path in tests.glob("test_*.py")
        if re.search(r"skipif\(\s*sys\.platform == \"darwin\"", path.read_text(encoding="utf-8"))
    )
    assert skipping == sorted(TRAIN_TESTS)


def test_the_batch_tests_time_limit_is_a_hang_guard_not_the_suites_ten_seconds() -> None:
    """They start hundreds of processes each, and a busy machine starts them
    slowly: at the suite's limit they failed pushes that had nothing wrong."""
    text = (SCRIPTS / "tests" / "test_merge_train_batch.py").read_text(encoding="utf-8")
    (limit,) = re.findall(r"^HANG_LIMIT = (\d+)$", text, flags=re.M)
    assert int(limit) >= 6 * 10  # six times the suite's
    assert "    pytest.mark.timeout(HANG_LIMIT),\n" in text
    # Nothing in a test stops a wait earlier than that.
    assert not re.search(r"\.wait\(timeout=|communicate\(timeout=", text)
    assert "timeout: int = 10 * HANG_LIMIT" in text


def test_the_lock_tests_that_the_job_runs_skip_themselves_without_flock() -> None:
    """Why the job insists on `flock`: this is the skip it must never meet."""
    for name in LOCK_TESTS:
        text = (SCRIPTS / "tests" / name).read_text(encoding="utf-8")
        assert re.search(
            r"skipif\(\s*not all\(shutil\.which\(tool\) for tool in \(\"bash\", \"flock\"\)\)", text
        )


# -- macOS: on train branches and main, and on a pull request no batch will take ------

PLATFORMS = (WORKFLOWS / "platform-tests.yml").read_text(encoding="utf-8")
NIGHTLY = (WORKFLOWS / "nightly.yml").read_text(encoding="utf-8")
LINUX_ONLY = '[{"name":"linux-arm64","os":"ubuntu-24.04-arm","suite":"all"}]'
BOTH = (
    '[{"name":"linux-arm64","os":"ubuntu-24.04-arm","suite":"all"},'
    '{"name":"macos-arm64-rust","os":"macos-15","suite":"rust"},'
    '{"name":"macos-arm64-python","os":"macos-15","suite":"python"}]'
)


def test_the_platform_workflow_runs_macos_unless_its_caller_says_not_to() -> None:
    assert (
        "on:\n  workflow_call:\n    inputs:\n      macos:\n"
        "        type: boolean\n        default: true\n"
    ) in PLATFORMS
    assert (
        f"        include: ${{{{ fromJSON(inputs.macos && '{BOTH}' || '{LINUX_ONLY}') }}}}\n"
    ) in PLATFORMS
    # Nothing else decides which platforms run.
    assert PLATFORMS.count("macos-15") == 2
    assert PLATFORMS.count("inputs.macos") == 1


def test_the_nightly_runs_macos() -> None:
    """It calls the workflow with nothing, and the default is to run it."""
    job = NIGHTLY.split("\n  platforms:\n", 1)[1].split("\n\n", 1)[0]
    assert job.strip() == "uses: ./.github/workflows/platform-tests.yml"


# The four reasons a pull request's own run includes macOS; any other event does.
MACOS = (
    "github.event_name != 'pull_request'"
    " || github.event.pull_request.user.type == 'Bot'"
    " || github.event.pull_request.head.repo.full_name != github.repository"
    " || needs.changes.outputs.platform_macos != 'false'"
    " || needs.changes.outputs.macos_label != 'false'"
)


def test_ci_runs_macos_on_pushes_and_on_pull_requests_no_batch_will_take() -> None:
    """A push is main or a train branch. A pull request gets macOS when a batch
    refuses it (a bot's, a fork's, one that changes .github/) or when it carries
    the `macos` label; every other one is tested on macOS by its batch's run."""
    job = _job("platforms")
    assert "    uses: ./.github/workflows/platform-tests.yml\n" in job
    assert f"    with:\n      macos: ${{{{ {MACOS} }}}}\n" in job


def test_macos_runs_when_either_answer_is_missing() -> None:
    """Both are compared with 'false': an answer that is missing (the base
    branch's classifier doesn't give one yet, a step that didn't run) is not a
    reason to leave macOS out."""
    assert "platform_macos == 'true'" not in CI
    assert "macos_label == 'true'" not in CI
    for name in ("platform_macos", "macos_label"):
        assert CI.count(f"needs.changes.outputs.{name}") == 1, name


def test_the_changes_job_gives_both_answers() -> None:
    job = _job("changes")
    assert "      platform_macos: ${{ steps.classify.outputs.platform_macos }}\n" in job
    assert "      macos_label: ${{ steps.macos.outputs.label }}\n" in job
    # A run of everything says so itself, without the classifier.
    assert 'echo "platform_macos=true"' in job


def test_the_label_is_read_when_the_run_starts_and_a_failure_to_read_it_runs_macos() -> None:
    job = _job("changes")
    step = job[job.index("      - id: macos\n") :]
    assert "        if: github.event_name == 'pull_request'\n" in step
    assert "gh api \"repos/$REPO/issues/$PR/labels\" --paginate --jq '.[].name'" in step
    assert "grep -qxF macos" in step
    # Three outcomes, and only one of them leaves macOS out.
    assert step.count('echo "label=true"') == 2
    assert step.count('echo "label=false"') == 1
    assert "    permissions:\n      contents: read\n      pull-requests: read\n" in job


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize(
    ("labels", "status", "expected"),
    [
        ("macos\nskip-docs\n", 0, "label=true"),
        ("skip-docs\nmacos-later\nnot-macos\n", 0, "label=false"),
        ("", 0, "label=false"),
        ("", 1, "label=true"),
        ("macos\n", 1, "label=true"),
    ],
)
def test_the_label_step_as_it_runs(tmp_path: Path, labels: str, status: int, expected: str) -> None:
    job = _job("changes")
    step = job[job.index("      - id: macos\n") :]
    match = re.search(r"^ {8}run: \|\n((?: {10}.*\n|\n)+)", step, flags=re.M)
    assert match is not None
    script = "\n".join(line[10:] for line in match.group(1).splitlines())
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (tmp_path / "labels").write_text(labels, encoding="utf-8")
    gh = bin_dir / "gh"
    gh.write_text(f"#!/bin/sh\ncat '{tmp_path / 'labels'}'\nexit {status}\n", encoding="utf-8")
    gh.chmod(0o755)
    output = tmp_path / "output"
    result = subprocess.run(
        ["bash", "-c", script],
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "GITHUB_OUTPUT": str(output),
            "REPO": "o/r",
            "PR": "7",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert output.read_text(encoding="utf-8").splitlines() == [expected]
