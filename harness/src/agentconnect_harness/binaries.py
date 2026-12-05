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


def build(*packages: str) -> None:
    """Build ``packages`` (debug) into :func:`target_dir`."""
    args = [arg for package in packages for arg in ("-p", package)]
    subprocess.run(  # noqa: S603 - our own arguments
        ["cargo", "build", "--quiet", "--locked", *args],  # noqa: S607
        cwd=REPO,
        env={**os.environ, "CARGO_TARGET_DIR": str(target_dir())},
        check=True,
    )


def binary(name: str) -> Path:
    """The binary ``name``, built first if it is missing or older than its
    sources."""
    path = target_dir() / "debug" / name
    sources = [REPO / d / "src" for d in BINARIES[name]]
    if not path.exists() or path.stat().st_mtime < _newest(sources):
        build(name)
    return path


def main() -> int:
    build(*BINARIES)
    # Named after the checkout's directory, so it can be found and deleted
    # with its worktree.
    print(f"harness binaries: {target_dir() / 'debug'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
