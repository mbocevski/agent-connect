"""The daemon database's schema version, which the Rust runtime checks
before it opens a file (ADR-011): ``testdata/store-schema.json`` records
each version's schema, and ``testdata/data-dir/`` is a data directory this
runtime made, which ``runtime/tests/data_dir.rs`` opens. After a schema
change, raise ``SCHEMA_VERSION`` in ``agentconnect/store.py`` and run
``scripts/gen_data_dir_fixture.py``."""

from __future__ import annotations

import importlib.util
import json
import random
import shutil
import sys
from pathlib import Path

import pytest

import agentconnect_core as ac
from agentconnect.store import SCHEMA_VERSION, SchemaTooNewError, Store

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_data_dir_fixture", ROOT / "scripts" / "gen_data_dir_fixture.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_data_dir_fixture"] = gen
_spec.loader.exec_module(gen)

FIXTURE = ROOT / "testdata" / "data-dir"


def _user_version(path: Path, db_key: bytes) -> int:
    db = ac.Database(str(path), db_key)
    try:
        return int(db.query("PRAGMA user_version", [])[0][0])
    finally:
        db.close()


def test_the_schema_record_is_current() -> None:
    """A schema change that keeps ``SCHEMA_VERSION`` fails here (the
    generator refuses to change a recorded version's hash)."""
    committed = (ROOT / "testdata" / "store-schema.json").read_text(encoding="utf-8")
    assert committed == gen.render_schema(), "stale: run scripts/gen_data_dir_fixture.py"
    assert json.loads(committed)["version"] == SCHEMA_VERSION


def test_a_store_records_its_schema_version(tmp_path: Path, rng: random.Random) -> None:
    db_key = rng.randbytes(ac.DB_KEY_LEN)
    path = tmp_path / "daemon.sqlite3"
    Store(path, db_key).close()
    assert _user_version(path, db_key) == SCHEMA_VERSION


def test_a_file_from_before_the_version_is_migrated_and_stamped(
    tmp_path: Path, rng: random.Random
) -> None:
    """Every existing data directory has ``user_version`` 0: this store
    opens it as before, then stamps it, and the Rust runtime accepts it
    (``testdata/data-dir/`` is made this way)."""
    db_key = rng.randbytes(ac.DB_KEY_LEN)
    path = tmp_path / "daemon.sqlite3"
    Store(path, db_key).close()
    db = ac.Database(str(path), db_key)
    db.execute_script("PRAGMA user_version = 0;")
    db.close()
    assert _user_version(path, db_key) == 0
    Store(path, db_key).close()
    assert _user_version(path, db_key) == SCHEMA_VERSION


def test_a_version_3_files_a2a_context_is_made_again_with_its_adapter(
    tmp_path: Path, rng: random.Random
) -> None:
    """It didn't say which adapter kept a row. The rows don't outlive a
    node's start, so the table is made again, as a new file's."""
    made = "SELECT sql FROM sqlite_master WHERE tbl_name = 'a2a_context' ORDER BY name"
    db_key = rng.randbytes(ac.DB_KEY_LEN)
    path = tmp_path / "daemon.sqlite3"
    Store(path, db_key).close()
    db = ac.Database(str(path), db_key)
    fresh = db.query(made, [])
    db.execute_script(
        """DROP TABLE a2a_context;
        CREATE TABLE a2a_context (seq INTEGER PRIMARY KEY AUTOINCREMENT, group_id TEXT NOT NULL,
            sender TEXT NOT NULL, instance TEXT NOT NULL, msg_id TEXT NOT NULL,
            entry TEXT NOT NULL);
        CREATE INDEX a2a_context_group ON a2a_context (group_id, seq);
        INSERT INTO a2a_context (group_id, sender, instance, msg_id, entry)
            VALUES ('g', 's', 'i', 'm', '{}');
        PRAGMA user_version = 3;"""
    )
    db.close()
    Store(path, db_key).close()
    db = ac.Database(str(path), db_key)
    try:
        assert db.query(made, []) == fresh
        assert db.query("SELECT seq FROM a2a_context", []) == []
    finally:
        db.close()
    assert _user_version(path, db_key) == SCHEMA_VERSION


def _files(path: Path) -> dict[str, bytes]:
    """The database and the files SQLite keeps beside it."""
    return {p.name: p.read_bytes() for p in sorted(path.parent.glob(path.name + "*"))}


def test_a_file_a_newer_version_stamped_is_refused_and_left_as_it_is(
    tmp_path: Path, rng: random.Random
) -> None:
    """After a downgrade: this version doesn't know that schema, so it
    neither reads nor migrates the file, and says what to do."""
    db_key = rng.randbytes(ac.DB_KEY_LEN)
    path = tmp_path / "daemon.sqlite3"
    Store(path, db_key).close()
    db = ac.Database(str(path), db_key)
    db.execute_script(f"PRAGMA user_version = {SCHEMA_VERSION + 1};")
    db.close()
    before = _files(path)
    with pytest.raises(SchemaTooNewError) as e:
        Store(path, db_key)
    assert (e.value.found, e.value.known) == (SCHEMA_VERSION + 1, SCHEMA_VERSION)
    message = str(e.value)
    assert f"schema {SCHEMA_VERSION + 1}" in message
    assert f"knows {SCHEMA_VERSION}" in message
    assert "newer" in message
    assert _files(path) == before  # nothing written
    assert _user_version(path, db_key) == SCHEMA_VERSION + 1


def test_the_data_dir_fixture_is_at_this_version_and_holds_its_rows(tmp_path: Path) -> None:
    """The directory the Rust runtime opens is one this code opens as it
    is: no migration ran on it since it was made."""
    data = tmp_path / "data"
    shutil.copytree(FIXTURE, data)
    db_key = gen.fixture_db_key()
    want = json.loads((ROOT / "testdata" / "data-dir.json").read_text(encoding="utf-8"))
    assert (
        _user_version(data / "daemon.sqlite3", db_key) == SCHEMA_VERSION == want["schema_version"]
    )
    store = Store(data / "daemon.sqlite3", db_key)
    try:
        group = store.group(want["group_id"])
    finally:
        store.close()
    assert group is not None
    assert (group.name, group.purpose, group.status) == (want["name"], want["purpose"], "active")
    assert sorted(p.name for p in FIXTURE.iterdir()) == [
        "README.md",
        "daemon.sqlite3",
        "mls.sqlite3",
    ], "no key files"
    assert "gen_data_dir_fixture.py" in (FIXTURE / "README.md").read_text(encoding="utf-8")


def test_the_data_dir_fixture_is_what_the_generator_makes(tmp_path: Path) -> None:
    """Regenerated, the directory holds the same rows (its bytes differ:
    SQLCipher salts every file)."""
    made = gen.make(tmp_path / "data-dir")
    committed = (ROOT / "testdata" / "data-dir.json").read_text(encoding="utf-8")
    assert gen.render_expected(made) == committed, "stale: run scripts/gen_data_dir_fixture.py"
    assert sorted(p.name for p in (tmp_path / "data-dir").iterdir()) == [
        "daemon.sqlite3",
        "mls.sqlite3",
    ]
