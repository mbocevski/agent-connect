"""The names of the files `scripts/gen_send_vectors.py` writes, without its
imports (the Python runtime, the native core), so that `scripts/check_manifest.py`
can ask for them where neither is installed.

`daemon/tests/test_send_vectors.py` holds the generator's files and the entries
of `testdata/` that name the generator to this list.
"""

from __future__ import annotations

from pathlib import Path

#: The files the generator writes.
FILES = frozenset(
    {
        "runtime-outbox.json",
        "runtime-outbox-schedule.json",
        "runtime-outbox-worker.json",
        "runtime-queue-message.json",
        "runtime-send-app.json",
        "runtime-send-commit.json",
        "runtime-send-frame.json",
    }
)


def output_names(_sections: Path) -> set[str]:
    """Every file the generator writes (it has no sections)."""
    return set(FILES)
