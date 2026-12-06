"""Write the data directory the Rust runtime must open (ADR-011, phase 1b).

* ``testdata/store-schema.json``: the daemon database's schema version
  (``agentconnect.store.SCHEMA_VERSION``) and a hash of the schema a fresh
  file gets at that version. A schema change that keeps the version fails
  here and in ``daemon/tests/test_store_schema.py``.
* ``testdata/data-dir/``: a data directory the Python runtime made
  (``mls.sqlite3`` and ``daemon.sqlite3``) with one group in it, and
  ``testdata/data-dir.json``, the rows a reader must find there.
  ``runtime/tests/data_dir.rs`` opens it with the Rust runtime.

Every identity and key in it is test-only: the identity and instance come
from a fixed test seed, and the database key from a fixed label.

usage: gen_data_dir_fixture.py [--check]   (--check: the schema record only;
``daemon/tests/test_store_schema.py`` regenerates the directory and checks
its rows, since SQLCipher's salts make the files differ every time)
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
# The keys stay out: the database key is derived from DB_KEY_LABEL.
KEPT = ("mls.sqlite3", "daemon.sqlite3")
DB_KEY_LABEL = b"agentconnect/test/data-dir-db-key"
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
            "raise it in daemon/src/agentconnect/store.py, run scripts/gen_data_dir_fixture.py "
            "again, and make the same change in runtime/src/store/schema.rs and schema.sql "
            "(TESTING.md, Daemon database schema)"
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


def fixture_db_key() -> bytes:
    """The fixture's database key, derived from a label (no key bytes are
    committed): ``runtime/tests/data_dir.rs`` derives the same one."""
    return hashlib.sha256(DB_KEY_LABEL).digest()


async def _make(data: Path) -> dict[str, Any]:
    """A data directory with one group in it, made by the Python runtime
    with no relay (the link backs off on the fake clock). Its identity and
    instance come from the test seed: they are test-only, and their keys
    stay in the temporary keystore."""
    keystore = FileKeystore(data / "keys")
    keystore.put("db_key", fixture_db_key())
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
        keystore=keystore,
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


def _set_user_version(path: Path, version: int) -> None:
    db = ac.Database(str(path), fixture_db_key())
    try:
        db.execute_script(f"PRAGMA user_version = {version};")
    finally:
        db.close()


def make(out: Path) -> dict[str, Any]:
    """Write the data directory to ``out`` and return what it holds.

    The daemon database is made as a file from before the schema version
    was recorded (``user_version`` 0) and then opened by this store, which
    migrates and stamps it: the path every existing data directory takes.
    """
    with tempfile.TemporaryDirectory() as d:
        data = Path(d) / "data"
        expected = asyncio.run(_make(data))
        daemon_db = data / "daemon.sqlite3"
        _set_user_version(daemon_db, 0)
        Store(daemon_db, fixture_db_key()).close()
        # The smallest file with the same contents.
        db = ac.Database(str(daemon_db), fixture_db_key())
        db.execute_script("VACUUM;")
        db.close()
        # The databases are replaced; anything else there (its README) stays.
        out.mkdir(parents=True, exist_ok=True)
        for name in KEPT:
            shutil.copyfile(data / name, out / name)
    return expected | {
        "description": (
            "What testdata/data-dir/ holds, a data directory the Python runtime made: the group "
            "it created (daemon.sqlite3's groups table, and its MLS state in mls.sqlite3), the "
            "identity (test-only, from a fixed seed), and the schema version the Python store "
            "stamped on a file that had none. Its database key is SHA-256 of the label "
            f"{DB_KEY_LABEL.decode()!r}; no key is committed. Written by "
            "scripts/gen_data_dir_fixture.py."
        ),
        "schema_version": SCHEMA_VERSION,
        # The test seed the identity and instance come from (Seeded).
        "seed": SEED,
        "stamped_from": 0,
        "epoch": 0,
    }


def render_expected(expected: dict[str, Any]) -> str:
    return json.dumps(expected, indent=2, sort_keys=True) + "\n"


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
    EXPECTED.write_text(render_expected(make(DATA_DIR)), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
