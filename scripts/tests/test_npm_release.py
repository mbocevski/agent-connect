"""The npm path of the release: scripts/npm_dist.py (packing), scripts/verify-npm.sh
(`just release-verify`) and the npm jobs of release.yml. Nothing publishes and
nothing talks to the registry: the verify tests use a fake `curl` and `npm`."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tarfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
DIST = REPO / "scripts" / "npm_dist.py"
VERIFY = REPO / "scripts" / "verify-npm.sh"
RELEASE_YML = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
JUSTFILE = (REPO / "justfile").read_text(encoding="utf-8")
# The tests that run a real `npm pack` get 60 s, not the suite's 10. Packing a small package
# takes about 0.2 s on a developer machine, warm or with an empty npm cache, but one run on a
# CI runner (four test workers, a cold disk, node starting for the first time) went past 10 s
# before it printed anything, and the same test passed in the other three Python jobs of that
# run. The time is npm's start-up on a loaded runner, not the script's work (which is one
# `npm --version` and one `npm pack`), so the limit is for those tests alone.
_skip_without_npm = pytest.mark.skipif(shutil.which("npm") is None, reason="needs npm")


def needs_npm[F: Callable[..., object]](test: F) -> F:
    return pytest.mark.timeout(60)(_skip_without_npm(test))


needs_jq = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("jq", "bash", "python3")), reason="needs jq, bash, python3"
)

_spec = importlib.util.spec_from_file_location("npm_dist", DIST)
assert _spec is not None
assert _spec.loader is not None
npm_dist = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(npm_dist)


@pytest.mark.parametrize(
    ("version", "semver", "tag"),
    [
        ("0.1.0", "0.1.0", "latest"),
        ("1.2.3", "1.2.3", "latest"),
        ("0.1.0a5", "0.1.0-alpha.5", "next"),
        ("0.2.0b1", "0.2.0-beta.1", "next"),
        ("2.0.0rc12", "2.0.0-rc.12", "next"),
    ],
)
def test_a_release_version_takes_npms_form_and_prereleases_never_take_latest(
    version: str, semver: str, tag: str
) -> None:
    assert npm_dist.semver(version) == semver
    assert npm_dist.dist_tag(version) == tag


@pytest.mark.parametrize("bad", ["0.1.0.dev0", "v0.1.0", "0.1", "0.1.0-alpha.1", ""])
def test_a_version_that_isnt_a_release_is_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="not a release version"):
        npm_dist.semver(bad)


def _manifest(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": "@agentconnect/web",
        "version": "0.1.0",
        "repository": {"type": "git", "url": "git+https://github.com/octo/repo.git"},
    }
    return base | changes


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"version": "0.0.9"}, "the release is '0.1.0'"),
        ({"private": True}, "private"),
        ({"name": ""}, "no name"),
        ({"repository": {"url": "git+https://github.com/other/repo.git"}}, "repository.url"),
        ({"repository": None}, "repository.url"),
    ],
)
def test_a_package_a_tag_may_not_publish_is_refused(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        npm_dist.check(_manifest(**changes), "0.1.0", "octo/repo")


@pytest.mark.parametrize(
    "url", ["git+https://github.com/octo/repo.git", "https://github.com/Octo/Repo"]
)
def test_a_package_naming_this_repository_is_accepted(url: str) -> None:
    npm_dist.check(_manifest(repository={"url": url}), "0.1.0", "octo/repo")


# Packing a directory needs nothing from the registry. An npm that looks for one
# (its update check, a retry) waits out network timeouts a test can't afford:
# one dry run took more than 10 s on a CI runner.
NO_NETWORK = {
    "npm_config_offline": "true",
    "npm_config_update_notifier": "false",
    "npm_config_fund": "false",
    "npm_config_audit": "false",
}


def _dist(
    tmp_path: Path, root: Path, version: str, publish: bool, *, plan: bool = False
) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "GITHUB_OUTPUT": str(tmp_path / "outputs"),
        "PUBLISH": str(publish).lower(),
        **NO_NETWORK,
    }
    env.pop("GITHUB_REPOSITORY", None)
    return subprocess.run(
        [
            *("python3", str(DIST), version, str(tmp_path / "out"), "--root", str(root)),
            *(["--plan"] if plan else []),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _outputs(tmp_path: Path) -> dict[str, str]:
    lines = (tmp_path / "outputs").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines)


def _web(tmp_path: Path, scripts: dict[str, str], **changes: Any) -> tuple[Path, Path]:
    root = tmp_path / "root"
    web = root / "sdk" / "web"
    web.mkdir(parents=True)
    manifest = _manifest(files=["index.js"], scripts=scripts, **changes)
    (web / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    (web / "index.js").write_text("export {};\n", encoding="utf-8")
    return root, web


@needs_npm
def test_a_dry_run_packs_a_private_package_and_offers_nothing_to_publish(tmp_path: Path) -> None:
    root, web = _web(tmp_path, {}, private=True, version="0.0.0")
    (web / "node_modules").mkdir()
    result = _dist(tmp_path, root, "0.1.0a5", publish=False)
    assert result.returncode == 0, result.stderr
    out = _outputs(tmp_path)
    assert (out["present"], out["tag"], out["semver"]) == ("false", "next", "0.1.0-alpha.5")
    (tarball,) = (tmp_path / "out").glob("*.tgz")
    assert tarball.name == out["tarball"] == "agentconnect-web-0.1.0-alpha.5.tgz"
    with tarfile.open(tarball) as t:
        assert sorted(t.getnames()) == ["package/index.js", "package/package.json"]
        member = t.extractfile("package/package.json")
        assert member is not None
        packed = json.load(member)
    assert packed["private"] is True  # npm refuses to publish it
    # The package in the tree is left as it was.
    assert json.loads((web / "package.json").read_text("utf-8"))["version"] == "0.0.0"


def test_a_tag_packs_nothing_of_a_private_package(tmp_path: Path) -> None:
    root, _ = _web(tmp_path, {}, private=True, version="0.0.0")
    result = _dist(tmp_path, root, "0.1.0", publish=True)
    assert result.returncode == 0, result.stderr
    assert "sdk/web is private; nothing to publish" in result.stdout
    assert _outputs(tmp_path)["present"] == "false"
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("version", ["0.1.0", "0.2.0a1"])
def test_a_tag_of_this_repository_publishes_no_npm_package(tmp_path: Path, version: str) -> None:
    """`sdk/web` is held back. Whoever takes `private` out publishes it with the next tag:
    that change replaces this test, in a pull request of its own."""
    result = _dist(tmp_path, REPO, version, publish=True)
    assert result.returncode == 0, result.stderr
    assert _outputs(tmp_path)["present"] == "false"
    assert not (tmp_path / "out").exists()


@needs_npm
def test_the_day_private_is_taken_out_a_tag_has_a_package_to_publish(tmp_path: Path) -> None:
    root, web = _web(tmp_path, {}, private=True)
    manifest = json.loads((web / "package.json").read_text("utf-8"))
    del manifest["private"]
    (web / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    result = _dist(tmp_path, root, "0.1.0", publish=True)
    assert result.returncode == 0, result.stderr
    out = _outputs(tmp_path)
    assert (out["present"], out["tarball"]) == ("true", "agentconnect-web-0.1.0.tgz")


def test_the_day_private_is_taken_out_the_version_has_to_be_the_releases(tmp_path: Path) -> None:
    root, _ = _web(tmp_path, {}, version="0.0.0")
    for publish in (True, False):  # the dry run says so before the tag does
        result = _dist(tmp_path, root, "0.1.0", publish=publish)
        assert result.returncode == 1
        assert "is at version '0.0.0', the release is '0.1.0'" in result.stderr


@pytest.mark.parametrize("private", ["true", "false", 0, 1, None])
def test_a_private_that_isnt_true_or_false_is_refused(tmp_path: Path, private: object) -> None:
    root, _ = _web(tmp_path, {}, private=private)
    result = _dist(tmp_path, root, "0.1.0", publish=True)
    assert result.returncode == 1
    assert "it has to be true or false" in result.stderr
    assert not (tmp_path / "out").exists()


@needs_npm
@pytest.mark.parametrize("private", [True, False])
def test_a_package_that_wasnt_built_isnt_packed(tmp_path: Path, private: bool) -> None:
    exports = {".": {"types": "./dist/index.d.ts", "default": "./index.js"}}
    root, _ = _web(tmp_path, {}, private=private, exports=exports)
    result = _dist(tmp_path, root, "0.1.0", publish=False)
    assert result.returncode == 1
    assert "isn't built (scripts/web.sh): it has no ./dist/index.d.ts" in result.stderr


@pytest.mark.parametrize(
    ("private", "publish", "build"),
    [(True, False, "true"), (True, True, "false"), (False, False, "true"), (False, True, "true")],
)
def test_the_plan_builds_what_the_run_packs(
    tmp_path: Path, private: bool, publish: bool, build: str
) -> None:
    root, _ = _web(tmp_path, {}, private=private)
    result = _dist(tmp_path, root, "0.1.0", publish=publish, plan=True)
    assert result.returncode == 0, result.stderr
    assert _outputs(tmp_path) == {"build": build}
    assert not (tmp_path / "out").exists()


@needs_npm
def test_a_package_is_packed_without_running_its_scripts(tmp_path: Path) -> None:
    root, web = _web(tmp_path, {"prepack": "touch RAN", "postpack": "touch RAN"})
    result = _dist(tmp_path, root, "0.1.0", publish=True)
    assert result.returncode == 0, result.stderr
    out = _outputs(tmp_path)
    assert (out["present"], out["tag"], out["name"]) == ("true", "latest", "@agentconnect/web")
    assert not (web / "RAN").exists()
    (web / "package.json").write_text(json.dumps(_manifest(version="9.9.9")), encoding="utf-8")
    second = tmp_path / "second"
    second.mkdir()
    wrong = _dist(second, root, "0.1.0", publish=True)
    assert wrong.returncode == 1
    assert "the release is '0.1.0'" in wrong.stderr


@needs_npm
def test_a_prepare_script_never_runs_whichever_npm_packs(tmp_path: Path) -> None:
    root, web = _web(tmp_path, {"prepare": "touch RAN"})
    version = subprocess.run(["npm", "--version"], capture_output=True, text=True, check=True)
    old = int(version.stdout.split(".")[0]) < npm_dist.HONOURS_IGNORE_SCRIPTS
    result = _dist(tmp_path, root, "0.1.0", publish=True)
    assert result.returncode == (1 if old else 0), result.stderr
    assert not (web / "RAN").exists()


# An npm that says which network settings it was given.
FAKE_ENV_NPM = """#!/bin/sh
if [ "$1" = --version ]; then echo 11.5.1; exit 0; fi
echo "$npm_config_offline $npm_config_update_notifier" >npm-env
echo '[{"name":"@agentconnect/web","filename":"web.tgz", "files": []}]'
"""


def test_npm_is_told_not_to_use_the_network_when_it_packs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, web = _web(tmp_path, {})
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    tool = bin_dir / "npm"
    tool.write_text(FAKE_ENV_NPM, encoding="utf-8")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    result = _dist(tmp_path, root, "0.1.0", publish=True)
    assert result.returncode == 0, result.stderr
    assert (web / "npm-env").read_text(encoding="utf-8") == "true false\n"


# An npm of a given version that would run `prepare` if asked to pack.
FAKE_OLD_NPM = """#!/bin/sh
if [ "$1" = --version ]; then echo "$FAKE_NPM_VERSION"; exit 0; fi
touch RAN
echo '[{"name":"@agentconnect/web","filename":"web.tgz", "files": []}]'
"""


@pytest.mark.parametrize(("version", "packs"), [("10.9.4", False), ("11.5.1", True)])
def test_an_npm_that_would_run_prepare_is_refused_before_it_packs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str, packs: bool
) -> None:
    root, web = _web(tmp_path, {"prepare": "touch RAN"})
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    tool = bin_dir / "npm"
    tool.write_text(FAKE_OLD_NPM, encoding="utf-8")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_NPM_VERSION", version)
    result = _dist(tmp_path, root, "0.1.0", publish=True)
    assert result.returncode == (0 if packs else 1), result.stderr
    assert (web / "RAN").exists() is packs  # only a pack touches it
    if not packs:
        assert "npm 10 runs a `prepare` script" in result.stderr


# -- release-verify --------------------------------------------------------------------

FAKE_CURL = """#!/usr/bin/env bash
echo "curl $*" >>"$FAKE_LOG"
[ -z "${FAKE_NO_ATTESTATIONS:-}" ] || exit 22
printf '%s' "$FAKE_ATTESTATIONS"
"""
FAKE_NPM = """#!/usr/bin/env bash
echo "npm $*" >>"$FAKE_LOG"
if [ "$1" = audit ] && [ -n "${FAKE_AUDIT_FAIL:-}" ]; then exit 1; fi
exit 0
"""


def _statement(
    repo: str = "https://github.com/octo/repo",
    path: str = ".github/workflows/release.yml",
    ref: str = "refs/tags/v0.1.0a5",
    subject: str = "pkg:npm/%40agentconnect/web@0.1.0-alpha.5",
) -> str:
    statement = {
        "subject": [{"name": subject}],
        "predicate": {
            "buildDefinition": {
                "externalParameters": {"workflow": {"repository": repo, "path": path, "ref": ref}}
            }
        },
    }
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    return json.dumps(
        {
            "attestations": [
                {
                    "predicateType": "https://github.com/npm/attestation/tree/main/specs/publish/v0.1"
                },
                {
                    "predicateType": "https://slsa.dev/provenance/v1",
                    "bundle": {"dsseEnvelope": {"payload": payload}},
                },
            ]
        }
    )


def _verify(
    tmp_path: Path, *, with_package: bool = True, private: bool = False, **env: str
) -> tuple[subprocess.CompletedProcess[str], str]:
    root = tmp_path / "root"
    (root / "sdk" / "web").mkdir(parents=True)
    if with_package:
        manifest = _manifest(**({"private": True} if private else {}))
        (root / "sdk/web/package.json").write_text(json.dumps(manifest), encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("curl", FAKE_CURL), ("npm", FAKE_NPM)):
        tool = bin_dir / name
        tool.write_text(body, encoding="utf-8")
        tool.chmod(0o755)
    log = tmp_path / "calls"
    full = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_LOG": str(log),
        "FAKE_ATTESTATIONS": _statement(),
        **env,
    }
    result = subprocess.run(
        ["bash", str(VERIFY), "0.1.0a5", "octo/repo", str(root)],
        env=full,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, log.read_text(encoding="utf-8") if log.exists() else ""


@needs_jq
def test_a_package_with_provenance_from_this_workflow_and_tag_verifies(tmp_path: Path) -> None:
    result, calls = _verify(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "/-/npm/v1/attestations/@agentconnect%2fweb@0.1.0-alpha.5" in calls
    assert "npm install --ignore-scripts" in calls
    assert "@agentconnect/web@0.1.0-alpha.5" in calls
    assert "npm audit signatures" in calls


@needs_jq
def test_a_package_without_provenance_fails(tmp_path: Path) -> None:
    result, calls = _verify(tmp_path, FAKE_NO_ATTESTATIONS="1")
    assert result.returncode != 0
    assert "no attestations" in result.stderr
    assert "npm audit" not in calls


@needs_jq
@pytest.mark.parametrize(
    "attestations",
    [
        json.dumps({"attestations": []}),
        _statement(repo="https://github.com/stranger/repo"),
        _statement(path=".github/workflows/ci.yml"),
        _statement(ref="refs/heads/main"),
        _statement(ref="refs/tags/v0.1.0a4"),
        _statement(subject="pkg:npm/%40agentconnect/other@0.1.0-alpha.5"),
    ],
)
def test_provenance_that_names_anything_else_fails(tmp_path: Path, attestations: str) -> None:
    result, calls = _verify(tmp_path, FAKE_ATTESTATIONS=attestations)
    assert result.returncode != 0
    assert "npm audit" not in calls


@needs_jq
def test_signatures_that_dont_check_out_fail(tmp_path: Path) -> None:
    result, _calls = _verify(tmp_path, FAKE_AUDIT_FAIL="1")
    assert result.returncode != 0
    assert "npm audit signatures failed" in result.stderr


@needs_jq
def test_without_a_package_there_is_nothing_to_verify(tmp_path: Path) -> None:
    result, calls = _verify(tmp_path, with_package=False)
    assert result.returncode == 0, result.stderr
    assert "nothing to verify" in result.stdout
    assert calls == ""


@needs_jq
def test_a_private_package_has_nothing_to_verify(tmp_path: Path) -> None:
    result, calls = _verify(tmp_path, private=True)
    assert result.returncode == 0, result.stderr
    assert "is private, so no release has it; nothing to verify" in result.stdout
    assert calls == ""


def test_release_verify_checks_the_npm_package() -> None:
    recipe = re.search(r"^release-verify [^\n]*:\n((?:    [^\n]*\n)+)", JUSTFILE, re.MULTILINE)
    assert recipe
    assert "scripts/verify-npm.sh {{ version }} {{ release_repo }}" in recipe.group(1)


# -- the workflow ----------------------------------------------------------------------


def _job(name: str) -> str:
    """The job's lines, without comments (a following job's comment included)."""
    body = RELEASE_YML.split(f"\n  {name}:\n", 1)[1]
    job = re.split(r"\n  [a-z][\w-]*:\n", body, maxsplit=1)[0]
    return "\n".join(line for line in job.splitlines() if not line.lstrip().startswith("#")) + "\n"


def test_the_publish_job_is_gated_to_tags_after_the_checks_and_mirrors_pypi() -> None:
    job = _job("npm")
    assert "if: needs.version.outputs.publish == 'true'" in job
    needs = re.search(r"needs: \[([^\]]*)\]", job)
    assert needs
    assert {"version", "npm-dist", "pypi-dist", "image", "repro"} <= {
        n.strip() for n in needs.group(1).split(",")
    }
    assert "environment:\n      name: npm" in job
    release = re.search(r"needs: \[([^\]]*)\]", _job("release"))
    assert release
    assert "npm" in release.group(1).split(", ")


def test_only_the_publish_job_can_ask_for_a_token_and_nothing_more() -> None:
    publish = _job("npm")
    permissions = re.findall(r"^      ([\w-]+): (read|write)", publish, flags=re.MULTILINE)
    assert permissions == [("id-token", "write")]
    assert "id-token" not in _job("npm-dist")
    for part in (publish, _job("npm-dist")):
        assert "NPM_TOKEN" not in part
        assert "NODE_AUTH_TOKEN" not in part
        assert "registry-url" not in part
        assert "secrets." not in part


def test_publishing_uses_provenance_a_tag_for_prereleases_and_no_lifecycle_scripts() -> None:
    publish = _job("npm")
    (command,) = re.findall(r"npm publish .*", publish)
    for flag in ("--provenance", "--access public", '--tag "$TAG"', "--ignore-scripts"):
        assert flag in command
    assert "TAG: ${{ needs.npm-dist.outputs.tag }}" in publish
    # Every step that acts is skipped while there is no package.
    steps = re.split(r"^      - ", publish.split("steps:\n", 1)[1], flags=re.MULTILINE)[1:]
    acting = [s for s in steps if "nothing to publish" not in s]
    assert acting
    for step in acting:
        assert step.startswith("if: needs.npm-dist.outputs.present == 'true'"), step


def test_the_dry_run_packs_and_never_publishes() -> None:
    dist = _job("npm-dist")
    assert 'python3 scripts/npm_dist.py "$VERSION" npm-dist' in dist
    assert "npm publish" not in dist
    assert "if: needs.version" not in dist  # runs on the dry run too


def test_only_scripts_the_guard_reads_run_the_web_package() -> None:
    """test_wheel_build_guard.py reads what `build` and `check` run, not the other tests."""
    web = (REPO / "scripts" / "web.sh").read_text(encoding="utf-8")
    assert re.findall(r"^npm run (?:--silent )?(\S+)$", web, re.MULTILINE) == ["build", "check"]


def test_what_is_packed_was_built_in_the_same_job() -> None:
    steps = _job("npm-dist").split("\n      - ")
    plan = next(i for i, s in enumerate(steps) if "npm-dist --plan" in s)
    build = next(i for i, s in enumerate(steps) if "run: scripts/web.sh" in s)
    pack = next(i for i, s in enumerate(steps) if s.startswith("id: pack"))
    assert plan < build < pack
    assert all("if: steps.plan.outputs.build == 'true'" in s for s in steps[plan + 1 : pack])


def test_every_action_of_the_npm_jobs_is_pinned_by_sha_and_no_expression_reaches_a_shell() -> None:
    for name in ("npm-dist", "npm"):
        job = _job(name)
        for uses in re.findall(r"uses: (\S+)", job):
            # An action of this repository is pinned by the checkout: test_wheel_build_guard.py
            # reads its lines, and those of every script that these jobs run.
            local = uses.startswith("./.github/actions/")
            assert local or re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", uses), uses
        for run in re.findall(r"run: (\|\n(?:          .*\n)+|[^\n]+)", job):
            assert "${{" not in run
