"""Write the data directory the Rust runtime must open (ADR-011, phase 1b).

* ``testdata/store-schema.json``: the daemon database's schema version
  (``agentconnect.store.SCHEMA_VERSION``) and a hash of the schema a fresh
  file gets at that version. A schema change that keeps the version fails
  here and in ``daemon/tests/test_store_schema.py``.
* ``testdata/data-dir/``: a data directory the Python runtime made (its key
  files, ``mls.sqlite3`` and ``daemon.sqlite3``) with one group in it, and
  ``testdata/data-dir.json``, the rows a reader must find there.
  ``runtime/tests/data_dir.rs`` opens it with the Rust runtime.

usage: gen_data_dir_fixture.py [--check]   (--check: the schema record only;
the data directory is checked by the tests that open it)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

import agentconnect_core as ac
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime
from agentconnect.store import SCHEMA_VERSION, Store

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_OUT = ROOT / "testdata" / "store-schema.json"
DATA_DIR = ROOT / "testdata" / "data-dir"
EXPECTED = ROOT / "testdata" / "data-dir.json"
# The files a data directory keeps that the runtime opens; the rest (the
# lock, the tokens, the socket) belong to the host.
KEPT = ("keys/db_key", "keys/identity", "keys/instance", "mls.sqlite3", "daemon.sqlite3")
SEED = 359


def schema_of(path: Path, db_key: bytes) -> list[Any]:
    """Every table and index of the database at ``path``, in name order."""
    db = ac.Database(str(path), db_key)
    try:
        return db.query(
            "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name", []
        )
    finally:
        db.close()


def schema_hash(rows: list[Any]) -> str:
    return hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()


def fresh_schema() -> str:
    """The hash of the schema a new file gets."""
    with tempfile.TemporaryDirectory() as d:
        key = bytes(hashlib.sha256(b"agentconnect/test/store-schema").digest())
        Store(Path(d) / "daemon.sqlite3", key).close()
        return schema_hash(schema_of(Path(d) / "daemon.sqlite3", key))


def schema_record() -> dict[str, Any]:
    """``store-schema.json``: every version's schema hash, the current one
    recomputed. An earlier version's hash never changes."""
    versions: dict[str, str] = {}
    if SCHEMA_OUT.is_file():
        versions = dict(json.loads(SCHEMA_OUT.read_text(encoding="utf-8"))["versions"])
    current = fresh_schema()
    recorded = versions.get(str(SCHEMA_VERSION))
    if recorded is not None and recorded != current:
        msg = (
            f"the daemon database's schema changed but SCHEMA_VERSION is still {SCHEMA_VERSION}: "
            "raise it in daemon/src/agentconnect/store.py"
        )
        raise SystemExit(msg)
    versions[str(SCHEMA_VERSION)] = current
    return {
        "description": (
            "The daemon database's schema version (PRAGMA user_version, "
            "agentconnect.store.SCHEMA_VERSION) and, for each version, the SHA-256 of the "
            "schema a new file gets (sqlite_master as JSON, by type and name). The Rust runtime "
            "opens only the current version (ADR-011). Written by scripts/gen_data_dir_fixture.py."
        ),
        "version": SCHEMA_VERSION,
        "versions": dict(sorted(versions.items(), key=lambda kv: int(kv[0]))),
    }


async def _make(data: Path) -> dict[str, Any]:
    """A data directory with one group in it, made by the Python runtime
    with no relay (the link backs off on the fake clock)."""
    config = Config(
        relay_url="ws://127.0.0.1:1",
        relay_host="127.0.0.1:1",
        data_dir=data,
        keystore="file",
        api_socket=data.parent / "s.sock",
    )
    runtime = Runtime(
        config,
        clock=FakeClock(),
        keystore=FileKeystore(data / "keys"),
        options=Options(testing=Seeded(SEED)),
        serve_api=False,
    )
    async with runtime as rt:
        group_id = (await rt.agent.create_group("Fixture", "made by the Python runtime"))[
            "group_id"
        ]
        await rt.agent.send(group_id, text="queued while offline")
        identity = rt.status()["identity"]
    return {
        "group_id": group_id,
        "name": "Fixture",
        "purpose": "made by the Python runtime",
        "identity": identity,
    }


def make() -> None:
    with tempfile.TemporaryDirectory() as d:
        data = Path(d) / "data"
        expected = asyncio.run(_make(data))
        db_key = (data / "keys" / "db_key").read_bytes()
        # The smallest file with the same contents (pages freed by the
        # migrations go).
        db = ac.Database(str(data / "daemon.sqlite3"), db_key)
        db.execute_script("VACUUM;")
        db.close()
        shutil.rmtree(DATA_DIR, ignore_errors=True)
        for name in KEPT:
            (DATA_DIR / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(data / name, DATA_DIR / name)
    expected |= {
        "description": (
            "What testdata/data-dir/ holds, a data directory the Python runtime made: the group "
            "it created (daemon.sqlite3's groups table, and its MLS state in mls.sqlite3 at "
            "epoch 0), the identity, and the schema version. Its keys are in data-dir/keys/, as "
            "the Python file keystore keeps them. Written by scripts/gen_data_dir_fixture.py."
        ),
        "schema_version": SCHEMA_VERSION,
        "epoch": 0,
    }
    EXPECTED.write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def render_schema() -> str:
    return json.dumps(schema_record(), indent=2) + "\n"


def main(argv: list[str]) -> int:
    text = render_schema()
    if "--check" in argv:
        if not SCHEMA_OUT.is_file() or SCHEMA_OUT.read_text(encoding="utf-8") != text:
            print(
                f"{SCHEMA_OUT.relative_to(ROOT)} is stale: run scripts/gen_data_dir_fixture.py",
                file=sys.stderr,
            )
            return 1
        return 0
    SCHEMA_OUT.write_text(text, encoding="utf-8")
    make()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
