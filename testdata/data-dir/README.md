# A recorded data directory

The Python runtime, which the Rust one replaced, made this directory. The
runtime's tests open it as it is (ADR-011): `runtime/tests/data_dir.rs` reads
its group from both databases and writes in a transaction. `data-dir.json`
next to it lists what is in it.

- `daemon.sqlite3` and `mls.sqlite3` are encrypted. Their key is SHA-256
  of a fixed label, which the tests derive again. No key file is committed.
- The identity and instance in it are test-only, made from a fixed test
  seed.
- Nothing makes it again: it stays at the schema version it has, and a newer
  runtime migrates a copy of it.
