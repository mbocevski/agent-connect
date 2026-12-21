#!/usr/bin/env python3
"""Fail if an agentconnect-core wheel contains a test-only hook.

The core's ``test-hooks`` cargo feature adds bindings that only tests may use
(``Client._add_knock_unchecked_for_testing``,
``Client._commit_unchecked_for_testing``, ``DirectoryKey._issue_token_for_testing``,
the module function ``_authorize_for_testing``, the node's drop gate,
``_arm_drop_gate_for_testing``, ``_drop_gate_for_testing`` and
``_open_drop_gate_for_testing``, ``_set_isolation_for_testing``,
``_in_the_runtime_for_testing``, the node's inbox read,
``Node._inbox_state_for_testing``, a hand-over to a Python adapter,
``Node._hand_over_for_testing``, ``_BUILT_FROM_FOR_TESTING``, the directory
the extension was built from, which a release wheel must not carry,
``_node_dispatchers_for_testing``, and a
test node's seed and clock, ``Node._open_for_testing`` and
``Node._advance_for_testing``), and the switch that writes a node's log
records to stderr, ``AC_TEST_NODE_LOG``. Release and reproducible builds
leave the feature off; this checks the built extension, which names every
binding it exports and every string it reads.

usage: scripts/check_wheel_hooks.py WHEEL [WHEEL ...]
"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

#: Bindings that exist only with the ``test-hooks`` feature.
TEST_HOOKS = (
    b"_add_knock_unchecked_for_testing",
    b"_commit_unchecked_for_testing",
    b"_authorize_for_testing",
    b"_issue_token_for_testing",
    b"_arm_drop_gate_for_testing",
    b"_drop_gate_for_testing",
    b"_open_drop_gate_for_testing",
    b"_set_isolation_for_testing",
    b"_in_the_runtime_for_testing",
    # The path the extension was built from, which names the builder's home
    # directory: it is exported under this name only with the feature.
    b"_BUILT_FROM_FOR_TESTING",
    b"_open_for_testing",
    b"_advance_for_testing",
    b"_inbox_state_for_testing",
    b"_hand_over_for_testing",
    b"_node_dispatchers_for_testing",
)

#: Strings only the ``test-hooks`` build carries that no binding exports:
#: the environment variable that turns on a node's log records on stderr.
TEST_STRINGS = (b"AC_TEST_NODE_LOG",)


def hooks_in(wheel: Path) -> list[str]:
    """The test-only hooks the wheel's native extension exports."""
    found: list[str] = []
    with zipfile.ZipFile(wheel) as z:
        for name in z.namelist():
            if "_native" not in name or not name.endswith((".so", ".pyd", ".dylib")):
                continue
            data = z.read(name)
            found += [h.decode() for h in (*TEST_HOOKS, *TEST_STRINGS) if h in data]
    return found


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    bad = 0
    for arg in argv:
        found = hooks_in(Path(arg))
        if found:
            print(f"{arg}: has test-only hooks: {', '.join(found)}", file=sys.stderr)
            bad += 1
        else:
            print(f"{arg}: no test-only hooks")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
