"""Every SQLite connection opens after OpenSSL is set up without its exit-time
cleanup (`agentconnect_core::db::init_sqlite`).

SQLCipher runs on OpenSSL, and OpenSSL's atexit cleanup on the main thread
can free what a worker thread's OpenSSL thread-stop frees as it exits: a
double free and a SIGABRT at exit. `init_sqlite` turns that cleanup off,
but only if it runs before the first connection. So rusqlite connections
open only through the helpers in `core/src/db.rs`, which call it first, and
code that opens an sqlx SQLite pool calls it before connecting.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    "core/src",
    "core-py/src",
    "runtime/src",
    "runtime-wasm/src",
    "relay/src",
    "directory/src",
)
HELPERS = "core/src/db.rs"
OPEN = re.compile(r"\bConnection::open")
POOL = re.compile(r"\bSqlitePoolOptions\b|\bSqlitePool::connect")


def _production(path: Path) -> str:
    """The file without its inline test module."""
    text = path.read_text(encoding="utf-8")
    return text.split("#[cfg(test)]\nmod tests", 1)[0]


def _sources() -> dict[str, str]:
    out = {}
    for top in SOURCES:
        for path in sorted((ROOT / top).rglob("*.rs")):
            if path.name == "tests.rs" or path.name.endswith("_tests.rs") or "tests" in path.parts:
                continue
            out[path.relative_to(ROOT).as_posix()] = _production(path)
    return out


def test_rusqlite_connections_open_only_through_the_helpers() -> None:
    elsewhere = [rel for rel, text in _sources().items() if OPEN.search(text) and rel != HELPERS]
    assert elsewhere == [], f"open the connection with agentconnect_core::db's helpers: {elsewhere}"


def test_each_helper_sets_openssl_up_before_it_opens() -> None:
    text = _sources()[HELPERS]
    bodies = re.split(r"\n(?:pub )?fn ", text)
    opening = [b for b in bodies if OPEN.search(b)]
    assert opening, "no helper opens a connection"
    for body in opening:
        opens = OPEN.search(body)
        assert opens is not None
        assert body.index("init_sqlite();") < opens.start(), body[:80]


def test_sqlx_pools_open_after_openssl_is_set_up() -> None:
    missing = [
        rel
        for rel, text in _sources().items()
        if POOL.search(text) and "init_sqlite();" not in text
    ]
    assert missing == [], f"call agentconnect_core::db::init_sqlite() before connecting: {missing}"
