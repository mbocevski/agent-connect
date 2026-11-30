"""Spike B: dump the schemas the browser storage must open.

- daemon.sql: the daemon database as `Store` creates it today (every
  migration applied), read back from `sqlite_master`.
- mls.sql: the MLS database as the core creates it: OpenMLS's SQLite storage
  migrations in order, then the core's records and journal tables.

Run from the repository root: uv run python spikes/browser-wasm/storage/dump_schema.py
"""

from __future__ import annotations

import re
import secrets
import sys
import tempfile
from pathlib import Path

from agentconnect.store import Store

OUT = Path(__file__).parent / "schema"


def daemon_schema() -> str:
    with tempfile.TemporaryDirectory() as d:
        store = Store(Path(d) / "daemon.sqlite3", secrets.token_bytes(32))
        rows = store._db.execute(
            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL "
            "AND name NOT LIKE 'sqlite_%' ORDER BY rowid"
        ).fetchall()
        store.close()
    return "".join(f"{r[0]};\n" for r in rows)


def mls_schema(registry: Path) -> str:
    (crate,) = registry.glob("index.crates.io-*/openmls_sqlite_storage-0.3.0")
    parts = [
        p.read_text()
        for p in sorted(
            (crate / "migrations").glob("V*__*.sql"), key=lambda p: int(p.name[1:].split("__")[0])
        )
    ]
    provider = (Path(__file__).parents[3] / "core/src/provider.rs").read_text()
    (records,) = re.findall(r'const RECORDS_SCHEMA: &str = "(.*?)";', provider, re.S)
    parts.append(re.sub(r"\\\n\s*", "", records).replace("\\", ""))
    return "\n".join(parts) + "\n"


def main() -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / "daemon.sql").write_text(daemon_schema())
    (OUT / "mls.sql").write_text(mls_schema(Path.home() / ".cargo/registry/src"))
    for f in sorted(OUT.glob("*.sql")):
        print(f.name, f.read_text().count("CREATE "), "CREATE statements", file=sys.stderr)


if __name__ == "__main__":
    main()
