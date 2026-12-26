"""Where the harness's relay and directory binaries are built, and building
them (``just build-relay-dev`` runs :func:`main`).

Each checkout gets its own target directory for them. Checkouts (worktrees)
that share one cargo target directory (``CARGO_TARGET_DIR``) also share the
artifacts of the workspace's packages: cargo names them without the
checkout's path, and reuses one whenever its sources aren't newer than it.
So a checkout whose files are older than another checkout's build would get
that other checkout's relay, and the harness would test the wrong one. With
a shared target, the binaries go to ``<CARGO_TARGET_DIR>/harness/<checkout>``
instead, which only this checkout builds into. The dependencies are built
there again once per checkout; that is the price of testing the right relay.
The directory is named after the checkout's directory (with a hash of its
path), and ``just build-relay-dev`` prints it: delete it with the worktree.

usage: python -m agentconnect_harness.binaries
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

#: The harness's binaries, with the sources each is built from.
BINARIES = {
    "agentconnect-relay": ("relay", "core"),
    "agentconnect-directory": ("directory", "core"),
}


def target_dir(repo: Path = REPO, env: dict[str, str] | None = None) -> Path:
    """The cargo target directory the harness's binaries are built in: the
    checkout's own ``target`` when no shared one is set, or one inside it;
    else this checkout's own directory under the shared one."""
    shared = (os.environ if env is None else env).get("CARGO_TARGET_DIR", "")
    if not shared:
        return repo / "target"
    # As cargo reads it: relative to where it runs, the checkout.
    target = Path(shared) if Path(shared).is_absolute() else repo / shared
    checkout = repo.resolve()
    if target.resolve().is_relative_to(checkout):
        return target
    tag = hashlib.sha256(str(checkout).encode()).hexdigest()[:12]
    return target / "harness" / f"{checkout.name}-{tag}"


def _newest(paths: list[Path]) -> float:
    return max((p.stat().st_mtime for d in paths for p in d.rglob("*.rs")), default=0.0)


def _stamp(binary_path: Path) -> Path:
    """The note beside a binary of its last build: its time is when that
    build started."""
    return binary_path.with_name(f"{binary_path.name}.built")


def _built_at(path: Path) -> float:
    """How new the sources the binary at ``path`` was built from can be. Cargo
    leaves a binary as it is when nothing in it changed (a file only tests
    compile, touched by a switch of branches), so the binary's own time would
    then call for a build at every start."""
    stamp = _stamp(path)
    noted = stamp.stat().st_mtime if stamp.exists() else 0.0
    return max(path.stat().st_mtime, noted)


def build(*packages: str) -> None:
    """Build ``packages`` (debug) into :func:`target_dir`."""
    args = [arg for package in packages for arg in ("-p", package)]
    out = target_dir() / "debug"
    out.mkdir(parents=True, exist_ok=True)
    # Made before the build, so that a change made while it runs counts as
    # newer; named as the stamp only once the build has succeeded. A file of
    # this process's own: the test workers build at the same time.
    handle, name = tempfile.mkstemp(prefix=".building-", dir=out)
    os.close(handle)
    started = Path(name)
    try:
        subprocess.run(  # noqa: S603 - our own arguments
            ["cargo", "build", "--quiet", "--locked", *args],  # noqa: S607
            cwd=REPO,
            env={**os.environ, "CARGO_TARGET_DIR": str(target_dir())},
            check=True,
        )
        # A link keeps the time, and replaces the old stamp in one step.
        for package in packages:
            link = Path(f"{name}-{package}")
            link.hardlink_to(started)
            link.replace(_stamp(out / package))
    finally:
        started.unlink(missing_ok=True)


def binary(name: str) -> Path:
    """The binary ``name``, which must be built and not older than its sources.

    Tests ask for it, so it is not built here: a cargo build runs far past a
    test's time limit, and the test would end saying nothing about why."""
    path = target_dir() / "debug" / name
    sources = [REPO / d / "src" for d in BINARIES[name]]
    if not path.exists():
        problem = "is missing"
    elif _built_at(path) < _newest(sources):
        problem = "is older than its sources"
    else:
        return path
    msg = f"{path} {problem}: run `just build-relay-dev`, then the tests again"
    raise RuntimeError(msg)


def main() -> int:
    build(*BINARIES)
    # Named after the checkout's directory, so it can be found and deleted
    # with its worktree.
    print(f"harness binaries: {target_dir() / 'debug'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
