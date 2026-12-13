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
import tomllib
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
#: Every way production code gets a SQLite connection: rusqlite's constructors,
#: and sqlx's pools, single connections and the options that connect them.
ANY_OPEN = re.compile(
    r"\bConnection::open|\bSqlitePoolOptions::new\b|\bSqlitePool::connect"
    r"|\bSqliteConnectOptions::(?:new|from_str)\b|\bSqliteConnection::connect"
)
#: What would open a connection out of ``ANY_OPEN``'s sight.
HIDDEN = re.compile(r"\brusqlite::[^;]*\bConnection as (?!_)|\bsqlite3_open")
FUNCTION = re.compile(r"\n[ \t]*(?:pub(?:\([^)]*\))? )?(?:const )?(?:async )?(?:unsafe )?fn ")
#: What must come before a connection opens: the core's helpers call
#: ``init_sqlite()``; the relay's openers take the answer of
#: ``init_sqlite_checked()`` as ``ready`` and refuse on an error.
CALLS = ("init_sqlite();", "ready.map_err(")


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


def test_init_sqlite_sets_openssl_up_without_its_exit_cleanup() -> None:
    """The mutation gate can't hold this (.cargo/mutants.toml excludes the
    function): what it prevents is a crash at exit that happens only now and
    then. ``openssl_sys::init`` initialises OpenSSL with ``NO_ATEXIT``. Every
    native build with SQLite calls it; the browser's SQLCipher has no
    OpenSSL (``sqlite-wasm-rs``)."""
    body = _sources()[HELPERS].split("pub fn init_sqlite() {\n", 1)[1].split("\n}\n", 1)[0]
    code = [line.strip() for line in body.splitlines() if not line.strip().startswith("//")]
    assert code == [
        "#[cfg(all(",
        'feature = "sqlite",',
        'not(all(target_family = "wasm", target_os = "unknown"))',
        "))]",
        "{",
        "openssl_sys::init();",
        "let _ = first_open(&FIRST_OPEN, Connection::open_in_memory);",
        "}",
    ]


def test_init_sqlite_finishes_sqlcipher_initialisation_before_any_thread_opens() -> None:
    """SQLite marks itself initialised before SQLCipher's own initialisation
    ran, so a second thread opening a connection meanwhile gets SQLCipher's
    "PRAGMA key requires a key of one or more characters" for a good key
    (result code 1). ``init_sqlite`` runs the first open to its end under a
    ``Once`` that every other thread waits for. Only a run of many starts
    under load shows the fault, so this checks the code is there."""
    body = _sources()[HELPERS].split("pub fn init_sqlite() {\n", 1)[1].split("\n}\n", 1)[0]
    assert "first_open(&FIRST_OPEN, Connection::open_in_memory)" in body
    assert body.index("openssl_sys::init()") < body.index("first_open(")
    # And the outcome is recorded, so a failure there is every later open's.
    assert "OnceLock" in _sources()[HELPERS]
    for helper in ("open_connection", "open_connection_in", "open_memory"):
        fn = _sources()[HELPERS].split(f"pub fn {helper}(", 1)[1].split("\n}\n", 1)[0]
        assert "initialised()?;" in fn, helper


def _code(text: str) -> str:
    """The text without its comment lines: a call named in one makes no call."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))


def test_every_path_that_opens_a_connection_sets_openssl_up_first() -> None:
    opening, missing = [], []
    for rel, text in _sources().items():
        for body in FUNCTION.split(_code(text)):
            found = ANY_OPEN.search(body)
            if found is None or body.lstrip().startswith(("//", "use ")):
                continue
            name = f"{rel}: {body.split('(', 1)[0].strip()}"
            if name == f"{HELPERS}: init_sqlite":
                # The function that does the setting up: its own open comes
                # after OpenSSL's set-up, which the test above pins.
                continue
            opening.append(name)
            if not any(call in body[: found.start()] for call in CALLS):
                missing.append(name)
    # The helpers, the relay's store and its backup.
    assert len(opening) >= 4, opening
    assert missing == [], f"call agentconnect_core::db::init_sqlite() before connecting: {missing}"


def test_the_relay_passes_its_openers_the_checked_answer() -> None:
    """``init_sqlite`` throws the first open's result away, so a relay that
    called it would open its pools on an SQLite that failed to initialise."""
    for rel in ("relay/src/sqlite.rs", "relay/src/backup.rs"):
        code = _code(_production(ROOT / rel))
        assert "agentconnect_core::db::init_sqlite_checked()" in code, rel
        assert "agentconnect_core::db::init_sqlite();" not in code, rel


def test_test_code_opens_connections_through_the_helpers_too() -> None:
    """A test that opens a raw connection can be the first in its process and
    race SQLCipher's one-time set-up against the tests that went through
    `init_sqlite`: the flake it closes comes back in CI."""
    offenders = []
    for top in SOURCES:
        for path in sorted((ROOT / top.rsplit("/", 1)[0]).rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel == HELPERS or "target" in path.parts or "fuzz" in path.parts:
                continue
            if OPEN.search(_code(path.read_text(encoding="utf-8"))):
                offenders.append(rel)
    assert offenders == [], f"open the connection with agentconnect_core::db's helpers: {offenders}"


#: What may come before a pool in a relay test: the set-up itself, or the
#: store's own open, which runs it.
RELAY_TEST_CALLS = ("init_sqlite();", "init_sqlite_checked()", "SqliteStore::open(")
#: A pool or connection a relay test makes, and `open_when`, which takes the
#: set-up's answer as an argument and so skips the set-up.
RELAY_TEST_OPEN = re.compile(ANY_OPEN.pattern + r"|\bopen_when\(")


def _relay_test_code() -> dict[str, str]:
    out = {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted((ROOT / "relay" / "tests").glob("*.rs"))
    }
    for path in sorted((ROOT / "relay" / "src").glob("*.rs")):
        tests = path.read_text(encoding="utf-8").split("#[cfg(test)]\nmod tests", 1)
        if len(tests) == 2:
            out[f"{path.relative_to(ROOT).as_posix()} (tests)"] = tests[1]
    return out


def test_relay_tests_set_openssl_up_before_they_make_a_pool() -> None:
    """A test that makes a pool first in its process lets SQLCipher initialise
    OpenSSL with its exit-time cleanup on, and the test binary can die at exit
    after the test passed (SIGSEGV on macOS, in CI). A relay test that opens a
    pool itself, or calls `open_when` (which takes the set-up's answer as an
    argument), calls `init_sqlite` first, or goes through `SqliteStore::open`."""
    opening, missing = [], []
    for rel, text in _relay_test_code().items():
        for body in FUNCTION.split(_code(text)):
            found = RELAY_TEST_OPEN.search(body)
            if found is None or body.lstrip().startswith(("//", "use ")):
                continue
            name = f"{rel}: {body.split('(', 1)[0].strip()}"
            opening.append(name)
            if not any(call in body[: found.start()] for call in RELAY_TEST_CALLS):
                missing.append(name)
    assert len(opening) >= 4, opening
    assert missing == [], f"call agentconnect_core::db::init_sqlite() first: {missing}"


def test_nothing_opens_a_connection_another_way() -> None:
    assert [rel for rel, text in _sources().items() if HIDDEN.search(_code(text))] == []


def test_every_crate_is_looked_at() -> None:
    members = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    assert {f"{m}/src" for m in members["members"]} <= set(SOURCES)
