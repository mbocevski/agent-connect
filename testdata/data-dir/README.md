# A data directory the Python runtime made

The Rust runtime's tests open this directory as it is (ADR-011, phase 1b):
`runtime/tests/data_dir.rs` reads its group from both databases and writes
in a transaction. `data-dir.json` next to it lists what is in it.

- `daemon.sqlite3` and `mls.sqlite3` are encrypted. Their key is SHA-256
  of a fixed label (in `scripts/gen_data_dir_fixture.py`), which the tests
  derive again. No key file is committed.
- The identity and instance in it are test-only, made from a fixed test
  seed.
- To regenerate it after a schema change (raise `SCHEMA_VERSION` in
  `daemon/src/agentconnect/store.py` first), run
  `uv run --all-packages python scripts/gen_data_dir_fixture.py`. The files
  differ every time, because SQLCipher salts each file, and the rows stay
  the same: `daemon/tests/test_store_schema.py` checks them.
