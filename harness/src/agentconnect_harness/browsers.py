"""What the browser tests share: a site on loopback, and the engines."""

from __future__ import annotations

import re
import shutil
import threading
from collections.abc import Awaitable, Callable, Generator, Mapping
from contextlib import contextmanager, suppress
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, NamedTuple, override


class _Quiet(SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, headers: Mapping[str, str], **kw: Any) -> None:
        self.more = headers
        super().__init__(*args, **kw)

    @override
    def end_headers(self) -> None:
        for name, value in self.more.items():
            self.send_header(name, value)
        super().end_headers()

    @override
    def log_message(self, format: str, *args: Any) -> None:
        pass


def headers(listed: str) -> dict[str, str]:
    """The headers of a list with one on each line."""
    return dict(line.split(": ", 1) for line in listed.splitlines())


@contextmanager
def serving(root: Path, headers: Mapping[str, str] | None = None) -> Generator[str]:
    """``root``, served from 127.0.0.1, each answer with ``headers`` as they are
    by then."""
    handler = partial(_Quiet, directory=str(root), headers={} if headers is None else headers)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()


ENGINES = ("chromium", "firefox", "webkit")


class Browser(NamedTuple):
    engine: str
    # Playwright's `Page`: only the browser tests have Playwright installed.
    page: Any
    # Ends the browser and starts it with the same profile; gives the new page.
    again: Callable[[], Awaitable[Any]]


# Said of a tab that crashed, so that its test's failure isn't read as one.
LOST = "the browser's own process ended; no check of the member failed"


def machine_now() -> str:
    """The memory the machine has left and who holds most of it, for a tab that
    crashed: its own log says nothing about either."""
    lines: list[str] = []
    with suppress(OSError):
        wanted = ("MemTotal:", "MemAvailable:", "SwapFree:", "Shmem:")
        meminfo = Path("/proc/meminfo").read_text().splitlines()
        lines += [line for line in meminfo if line.startswith(wanted)]
    with suppress(OSError):
        # Where the browsers' profiles are (scripts/ram-tmp.sh); only measured.
        shm = shutil.disk_usage("/dev/shm")  # noqa: S108
        lines.append(f"shared memory: {shm.used >> 20} MiB used of {shm.total >> 20} MiB")
    holders: list[tuple[int, str]] = []
    for proc in Path("/proc").glob("[0-9]*"):
        with suppress(OSError):
            status = (proc / "status").read_text()
            held = re.search(r"^VmRSS:\s+(\d+) kB", status, re.MULTILINE)
            if held:
                name = status.partition("\n")[0].removeprefix("Name:").strip()
                holders.append((int(held[1]) // 1024, f"{name} ({proc.name})"))
    lines += [f"{mib} MiB {who}" for mib, who in sorted(holders, reverse=True)[:8]]
    return "\n".join(lines)


STORED = """async () => {
  const files = [];
  for await (const [name] of (await navigator.storage.getDirectory()).entries()) files.push(name);
  return [(await indexedDB.databases()).map((d) => d.name).sort(), files.sort()];
}"""

NO_FILES = """async (name) =>
  (await navigator.storage.getDirectory()).removeEntry(name, { recursive: true })"""

NO_KEYS = """(name) => new Promise((done, fail) => {
  const gone = indexedDB.deleteDatabase(name);
  gone.onsuccess = () => done();
  gone.onerror = gone.onblocked = () => fail(new Error("not deleted"));
})"""

# Damages the keystore `name` for good: its secrets stay, and nothing opens them.
NO_WRAPPING = """(name) => new Promise((done, fail) => {
  const opening = indexedDB.open(name);
  opening.onerror = () => fail(opening.error);
  opening.onsuccess = () => {
    const db = opening.result, tx = db.transaction("wrapping", "readwrite");
    tx.objectStore("wrapping").delete("key");
    tx.oncomplete = () => { db.close(); done(); };
    tx.onabort = () => fail(tx.error);
  };
})"""
