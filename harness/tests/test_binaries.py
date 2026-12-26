"""Where the harness builds its relay and directory binaries
(``agentconnect_harness.binaries``).

The failure it prevents: checkouts that share one cargo target directory
share the artifacts of the workspace's packages, which cargo names without
the checkout's path and reuses whenever their sources aren't newer. A
checkout whose relay sources are older than another checkout's build got
that checkout's relay from ``just build-relay-dev``, and the harness tested
the wrong one: two ``test_queue_overflow.py`` scenarios failed on a clean
checkout until the relay's sources were touched."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agentconnect_harness import binaries

CARGO_TOML = '[package]\nname = "probe"\nversion = "0.1.0"\nedition = "2021"\n'


def _checkout(root: Path, name: str, says: str) -> Path:
    checkout = root / name
    (checkout / "src").mkdir(parents=True)
    (checkout / "Cargo.toml").write_text(CARGO_TOML)
    (checkout / "src" / "main.rs").write_text(f'fn main() {{ println!("{says}"); }}\n')
    return checkout


def _build_and_run(checkout: Path, target: Path) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CARGO_TARGET")}
    env |= {"CARGO_TERM_COLOR": "never", "CARGO_TARGET_DIR": str(target)}
    subprocess.run(
        ["cargo", "build", "--offline", "--quiet"],
        cwd=checkout,
        env=env,
        check=True,
        capture_output=True,
    )
    out = subprocess.run(
        [str(target / "debug" / "probe")], check=True, capture_output=True, text=True
    )
    return out.stdout.strip()


@pytest.mark.skipif(shutil.which("cargo") is None, reason="needs cargo")
# Real cargo builds of a tiny crate: well under a second on an idle machine,
# more than the default 10 s on a loaded runner.
@pytest.mark.timeout(120)
def test_a_checkout_with_older_sources_gets_its_own_binary(tmp_path: Path) -> None:
    """Two checkouts of one crate share a cargo target; the second one's
    sources are older than the first one's build. Built into the shared
    directory itself, the second gets the first one's binary (what cargo
    does); built where the harness builds, each gets its own."""
    shared = tmp_path / "shared"
    a = _checkout(tmp_path, "a", "from a")
    b = _checkout(tmp_path, "b", "from b")
    for f in (b / "Cargo.toml", b / "src" / "main.rs"):
        os.utime(f, (1_000_000_000, 1_000_000_000))
    env = {"CARGO_TARGET_DIR": str(shared)}
    # The cause, as cargo has it.
    assert _build_and_run(a, shared) == "from a"
    assert _build_and_run(b, shared) == "from a"
    # The harness's directories.
    assert _build_and_run(a, binaries.target_dir(a, env)) == "from a"
    assert _build_and_run(b, binaries.target_dir(b, env)) == "from b"
    assert _build_and_run(a, binaries.target_dir(a, env)) == "from a"


def test_each_checkout_has_its_own_directory_under_a_shared_target(tmp_path: Path) -> None:
    a, b = tmp_path / "x" / "agent-connect", tmp_path / "y" / "agent-connect"
    for checkout in (a, b):
        checkout.mkdir(parents=True)
    env = {"CARGO_TARGET_DIR": str(tmp_path / "shared")}
    ta, tb = binaries.target_dir(a, env), binaries.target_dir(b, env)
    assert ta != tb
    assert ta.parent == tb.parent == tmp_path / "shared" / "harness"
    assert ta.name.startswith("agent-connect-")
    assert binaries.target_dir(a, env) == ta  # stable across runs


def test_a_checkouts_own_target_is_used_as_it_is(tmp_path: Path) -> None:
    """No shared target, or one inside the checkout: nothing else builds there."""
    assert binaries.target_dir(tmp_path, {}) == tmp_path / "target"
    assert binaries.target_dir(tmp_path, {"CARGO_TARGET_DIR": ""}) == tmp_path / "target"
    inside = tmp_path / "build"
    assert binaries.target_dir(tmp_path, {"CARGO_TARGET_DIR": str(inside)}) == inside
    # Relative, as cargo reads it from the checkout.
    assert binaries.target_dir(tmp_path, {"CARGO_TARGET_DIR": "out"}) == tmp_path / "out"


def test_binaries_are_built_where_they_are_looked_for(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``build`` builds into ``target_dir``; ``binary`` returns the path there,
    and never builds: a missing or outdated one is an error that says what to
    run."""
    monkeypatch.setenv("CARGO_TARGET_DIR", str(tmp_path / "shared"))
    built: list[dict[str, Any]] = []

    def run(args: list[str], **kwargs: Any) -> None:
        built.append({"args": args, **kwargs})
        path = binaries.target_dir() / "debug" / args[-1]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("")

    monkeypatch.setattr(binaries.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="is missing: run `just build-relay-dev`"):
        binaries.binary("agentconnect-relay")
    assert built == []
    binaries.build("agentconnect-relay")
    path = binaries.binary("agentconnect-relay")
    assert path == binaries.target_dir() / "debug" / "agentconnect-relay"
    assert built[0]["args"][-2:] == ["-p", "agentconnect-relay"]
    assert built[0]["env"]["CARGO_TARGET_DIR"] == str(binaries.target_dir())
    assert built[0]["cwd"] == binaries.REPO
    # Older than its sources, and so is the note of the last build.
    os.utime(path, (0, 0))
    os.utime(path.with_name(f"{path.name}.built"), (0, 0))
    with pytest.raises(RuntimeError, match="older than its sources: run `just build-relay-dev`"):
        binaries.binary("agentconnect-relay")
    assert len(built) == 1
    assert binaries.main() == 0
    assert str(binaries.target_dir() / "debug") in capsys.readouterr().out
    assert built[-1]["args"][-4:] == [
        "-p",
        "agentconnect-relay",
        "-p",
        "agentconnect-directory",
    ]


def _source_and_fake_cargo(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[Path, list[list[str]]]:
    """A checkout with one source file, and a cargo that, as the real one
    after a change to a file only tests compile, leaves a binary it has
    untouched. Returns the source and what cargo was asked."""
    source = tmp_path / "repo" / "relay" / "src" / "tests.rs"
    source.parent.mkdir(parents=True)
    source.write_text("")
    os.utime(source, (1_000_000_000, 1_000_000_000))
    monkeypatch.setattr(binaries, "REPO", tmp_path / "repo")
    monkeypatch.setattr(binaries, "target_dir", lambda: tmp_path / "target")
    built: list[list[str]] = []

    def run(args: list[str], **_: Any) -> None:
        built.append(args)
        path = tmp_path / "target" / "debug" / args[-1]
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("")
            os.utime(path, (1_100_000_000, 1_100_000_000))

    monkeypatch.setattr(binaries.subprocess, "run", run)
    return source, built


def test_a_newer_source_cargo_has_nothing_to_build_for_is_settled_by_a_build(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source, built = _source_and_fake_cargo(monkeypatch, tmp_path)
    binaries.build("agentconnect-relay")
    path = binaries.binary("agentconnect-relay")
    # As after a switch of branches: a source newer than the last build.
    stamp = path.with_name(f"{path.name}.built")
    os.utime(stamp, (1_100_000_000, 1_100_000_000))
    os.utime(source, (1_200_000_000, 1_200_000_000))
    with pytest.raises(RuntimeError, match="older than its sources"):
        binaries.binary("agentconnect-relay")
    # Cargo leaves the binary as it is, but the build is noted.
    binaries.build("agentconnect-relay")
    assert binaries.binary("agentconnect-relay") == path
    assert len(built) == 2
    # A change made after that build is still seen.
    os.utime(source, (2**31, 2**31))
    with pytest.raises(RuntimeError, match="older than its sources"):
        binaries.binary("agentconnect-relay")


def test_a_change_made_while_cargo_builds_is_not_missed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source, _ = _source_and_fake_cargo(monkeypatch, tmp_path)
    cargo = binaries.subprocess.run

    def edited_meanwhile(args: list[str], **kwargs: Any) -> None:
        cargo(args, **kwargs)
        # The stamp is of the start: anything written from then on is newer.
        stamp = next((tmp_path / "target" / "debug").glob(".*"))
        later = stamp.stat().st_mtime + 1
        os.utime(source, (later, later))

    monkeypatch.setattr(binaries.subprocess, "run", edited_meanwhile)
    binaries.build("agentconnect-relay")
    with pytest.raises(RuntimeError, match="older than its sources"):
        binaries.binary("agentconnect-relay")


def test_a_failed_build_leaves_no_note_of_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _source_and_fake_cargo(monkeypatch, tmp_path)

    def fails(args: list[str], **_: Any) -> None:
        raise subprocess.CalledProcessError(101, args)

    monkeypatch.setattr(binaries.subprocess, "run", fails)
    with pytest.raises(subprocess.CalledProcessError):
        binaries.build("agentconnect-relay")
    assert list((tmp_path / "target" / "debug").iterdir()) == []
