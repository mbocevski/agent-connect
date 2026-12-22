"""scripts/clean-workspace-artifacts.sh, against a real (tiny) cargo workspace.

The failure it prevents: worktrees that share one cargo target directory share
the artifacts of the workspace's packages, and a test binary bakes in the
`CARGO_MANIFEST_DIR` of the checkout that built it. After that checkout is
removed, a checkout with older files reuses the binary and its tests can't find
the files they read through that path. The merge train hit it with 16 `testdata`
tests failing in a PR that was fine."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "clean-workspace-artifacts.sh"
pytestmark = [
    pytest.mark.skipif(
        not all(shutil.which(t) for t in ("git", "cargo", "jq", "bash")),
        reason="needs git, cargo, jq and bash",
    ),
    # Real cargo builds of a tiny crate: well under a second on an idle
    # machine, more than the default 10 s on a loaded CI runner.
    pytest.mark.timeout(120),
]

CARGO_TOML = '[package]\nname = "probe"\nversion = "0.1.0"\nedition = "2021"\n'
READS = (
    "#[test]\n"
    "fn reads_its_data() {\n"
    '    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt")).unwrap();\n'
    "}\n"
)


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "CARGO_TARGET"))}
    return {
        **env,
        "GIT_CONFIG_GLOBAL": str(tmp_path / "gitconfig"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "CARGO_TERM_COLOR": "never",
        **extra,
    }


def _git(repo: Path, env: dict[str, str], *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], env=env, check=True, capture_output=True)


def _cargo_test(
    checkout: Path, env: dict[str, str], *args: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["cargo", "test", "--offline", "--quiet", *args],
        cwd=checkout,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _scene(tmp_path: Path, *build: str) -> tuple[Path, Path, dict[str, str]]:
    """A repository with an old worktree B, a newer worktree A built into the
    shared target and then removed; returns B and the environment."""
    (tmp_path / "gitconfig").write_text(
        "[user]\n\tname = T\n\temail = t@example.com\n[commit]\n\tgpgSign = false\n"
        "[init]\n\tdefaultBranch = main\n",
        encoding="utf-8",
    )
    env = _env(tmp_path, CARGO_TARGET_DIR=str(tmp_path / "target"))
    main = tmp_path / "main"
    (main / "src").mkdir(parents=True)
    (main / "tests").mkdir()
    (main / "Cargo.toml").write_text(CARGO_TOML, encoding="utf-8")
    (main / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
    (main / "tests" / "reads.rs").write_text(READS, encoding="utf-8")
    (main / "data.txt").write_text("data\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(main)], env=env, check=True)
    _git(main, env, "add", ".")
    _git(main, env, "commit", "-q", "-m", "base")
    b = tmp_path / "B"
    _git(main, env, "worktree", "add", "-q", str(b), "-b", "b")
    # B's files are older than anything built later (a long-lived checkout).
    for path in b.rglob("*"):
        if path.is_file() and ".git" not in path.parts:
            os.utime(path, (1_577_836_800, 1_577_836_800))
    a = tmp_path / "A"
    _git(main, env, "worktree", "add", "-q", str(a), "-b", "a")
    built = _cargo_test(a, env, *build)
    assert built.returncode == 0, built.stdout + built.stderr
    shutil.rmtree(a)
    _git(main, env, "worktree", "prune")
    return b, main, env


def test_a_checkout_runs_the_test_binary_a_removed_one_built_unless_the_workspace_is_cleaned(
    tmp_path: Path,
) -> None:
    b, _main, env = _scene(tmp_path)
    # The failure: B's old files make the artifact look fresh, and the binary
    # reads A's (gone) `data.txt`.
    stale = _cargo_test(b, env)
    assert stale.returncode != 0
    assert "reads_its_data" in stale.stdout + stale.stderr
    cleaned = subprocess.run(
        ["bash", str(SCRIPT), str(b)], env=env, capture_output=True, text=True, check=False
    )
    assert cleaned.returncode == 0, cleaned.stderr
    assert "cleaned 1 workspace packages" in cleaned.stdout
    fixed = _cargo_test(b, env)
    assert fixed.returncode == 0, fixed.stdout + fixed.stderr


def _host() -> str:
    version = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True).stdout
    return next(line.split()[1] for line in version.splitlines() if line.startswith("host: "))


def _libraries(target: Path, name: str) -> set[str]:
    return {str(p.relative_to(target)) for p in target.rglob(f"lib{name}*.rlib")}


def test_a_release_test_binary_a_removed_checkout_built_is_not_reused(tmp_path: Path) -> None:
    """`cargo clean -p` alone only clears the dev profile; `uv sync` builds
    the core's binding in release."""
    b, _main, env = _scene(tmp_path, "--release")
    assert _cargo_test(b, env, "--release").returncode != 0
    cleaned = subprocess.run(
        ["bash", str(SCRIPT), str(b)], env=env, capture_output=True, text=True, check=False
    )
    assert cleaned.returncode == 0, cleaned.stderr
    fixed = _cargo_test(b, env, "--release")
    assert fixed.returncode == 0, fixed.stdout + fixed.stderr


def test_every_profile_and_target_directory_is_cleaned_and_dependencies_kept(
    tmp_path: Path,
) -> None:
    dep = tmp_path / "dep"
    (dep / "src").mkdir(parents=True)
    (dep / "Cargo.toml").write_text(
        '[package]\nname = "kept"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8"
    )
    (dep / "src" / "lib.rs").write_text("pub fn g() {}\n", encoding="utf-8")
    target = tmp_path / "target"
    # Made before cargo builds in it, as scripts/target-dir.sh makes the
    # hook's: it has no CACHEDIR.TAG, and `cargo clean --target-dir` wants one.
    target.mkdir()
    env = _env(tmp_path, CARGO_TARGET_DIR=str(target))
    manifest = CARGO_TOML + '[dependencies]\nkept = { path = "../dep" }\n'
    # The checkout that built had a profile the one that cleans doesn't define.
    builder, cleaner = tmp_path / "builder", tmp_path / "cleaner"
    for checkout, profiles in (
        (builder, '[profile.other]\ninherits = "release"\n'),
        (cleaner, ""),
    ):
        (checkout / "src").mkdir(parents=True)
        (checkout / "Cargo.toml").write_text(manifest + profiles, encoding="utf-8")
        (checkout / "src" / "lib.rs").write_text("pub fn f() { kept::g() }\n", encoding="utf-8")
    host = _host()
    nested = str(target / "harness" / "one")
    for args in (
        [],
        ["--release"],
        ["--profile", "other"],
        ["--target", host],
        ["--target", host, "--release"],
        ["--target-dir", nested],
        ["--target-dir", nested, "--release"],
    ):
        subprocess.run(
            ["cargo", "build", "--offline", "--quiet", *args], cwd=builder, env=env, check=True
        )
    kept = _libraries(target, "kept")
    assert len(_libraries(target, "probe")) >= 7
    subprocess.run(
        ["cargo", "generate-lockfile", "--offline", "--quiet"], cwd=cleaner, env=env, check=True
    )

    cleaned = subprocess.run(
        ["bash", str(SCRIPT), str(cleaner)], env=env, capture_output=True, text=True, check=False
    )

    assert cleaned.returncode == 0, cleaned.stderr
    assert _libraries(target, "probe") == set()
    assert _libraries(target, "kept") == kept


def test_without_a_shared_target_nothing_is_cleaned(tmp_path: Path) -> None:
    b, _main, env = _scene(tmp_path)
    env = {k: v for k, v in env.items() if k != "CARGO_TARGET_DIR"}
    result = subprocess.run(
        ["bash", str(SCRIPT), str(b)], env=env, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0
    assert "nothing to clean" in result.stdout
    assert not (b / "target").exists()


def test_a_checkout_cargo_cant_read_fails_rather_than_leaving_the_artifacts(
    tmp_path: Path,
) -> None:
    env = _env(tmp_path, CARGO_TARGET_DIR=str(tmp_path / "target"))
    empty = tmp_path / "empty"
    empty.mkdir()
    result = subprocess.run(
        ["bash", str(SCRIPT), str(empty)], env=env, capture_output=True, text=True, check=False
    )
    assert result.returncode != 0


def test_cleaning_removes_the_record_of_the_checkout_that_built_in_the_directory(
    tmp_path: Path,
) -> None:
    """The merge train shares a target directory on purpose and cleans before it
    builds; the pre-push hook must not warn it about the checkout that built
    there last."""
    b, _main, env = _scene(tmp_path)
    target = Path(env["CARGO_TARGET_DIR"])
    record = target / "ac-built-from"
    record.write_text("/home/someone/other-worktree\n", encoding="utf-8")
    cleaned = subprocess.run(
        ["bash", str(SCRIPT), str(b)], env=env, capture_output=True, text=True, check=False
    )
    assert cleaned.returncode == 0, cleaned.stderr
    assert not record.exists()
    assert target.is_dir()
