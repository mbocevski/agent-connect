"""What a host may set on a runtime beyond its config, and the test seams,
which only the test-hooks build of ``agentconnect-core`` takes."""

from __future__ import annotations

import dataclasses
import random
from dataclasses import dataclass
from typing import Any

import agentconnect_core as ac
from agentconnect.identity import Seeded

STOP_FLUSH_SECS = 3.0  # how long stop() lets queued sends go out


@dataclass(frozen=True)
class Options:
    """Test seams; production uses the defaults."""

    testing: Seeded | None = None
    backoff_rng: random.Random | None = None
    keyring_backend: Any = None
    # Who holds the data-directory lock, as told to a second runtime.
    lock_owner: str = "daemon"
    # Discovery (docs/discovery.md): an httpx transport for every directory
    # request and one for the relay's REST calls, an owner-file fetcher
    # (agentconnect.ownerfile.Fetcher), and a door lifetime below the
    # config's minimum.
    directory_transport: Any = None
    relay_transport: Any = None
    owner_fetcher: Any = None
    door_lifetime_secs: int | None = None


#: The binding only the test-hooks build exports. scripts/check_wheel_hooks.py
#: fails a wheel that has it, and scripts/tests/test_check_wheel_hooks.py
#: keeps this name on that list, so a rename can't pass a release build off
#: as a test one.
TEST_BUILD_MARKER = "_open_for_testing"
#: The ``Options`` fields any host may set: every other one is a test seam.
HOST_OPTIONS = frozenset({"lock_owner", "backoff_rng"})


def test_hooks_build() -> bool:
    """Whether ``agentconnect_core`` is the test-hooks build (the one the
    test suites build; a release wheel never is)."""
    return hasattr(ac.Node, TEST_BUILD_MARKER)


def host_options(options: Options | None) -> Options:
    """A host's ``options``, refused when they set a test seam outside the
    test-hooks build: ``testing`` derives the identity, instance and MLS keys
    from a seed, ``keyring_backend`` hands in the key storage,
    ``owner_fetcher`` decides what an owner-domain check sees (and so a
    rule's automatic approvals), and the transports and the door lifetime
    replace what the config sets. Only ``lock_owner`` and ``backoff_rng``
    are a host's to set. Raises ``ValueError`` naming the fields."""
    options = options or Options()
    # Every seam is unset when None (its default): compared by identity, so
    # nothing passes as unset by claiming to equal None.
    seams = sorted(
        f.name
        for f in dataclasses.fields(Options)
        if f.name not in HOST_OPTIONS and getattr(options, f.name) is not None
    )
    if seams and not test_hooks_build():
        named = ", ".join(f"Options.{name}" for name in seams)
        msg = f"{named}: for tests only: they need the test-hooks build of agentconnect-core"
        raise ValueError(msg)
    return options
