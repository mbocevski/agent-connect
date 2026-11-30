"""Spike B: run a page of this directory in headless browsers and print what
it leaves in `window.result`.

Usage (from this directory):
    uv run --with playwright python run.py web/smoke.html [chromium firefox webkit]
"""

from __future__ import annotations

import functools
import http.server
import json
import os
import sys
import tempfile
import threading
from pathlib import Path
from typing import ClassVar

from playwright.sync_api import sync_playwright

HERE = Path(__file__).parent
PERSISTENT = os.environ.get("SPIKE_PERSISTENT") == "1"


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map: ClassVar[dict[str, str]] = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".wasm": "application/wasm",
        ".js": "text/javascript",
    }

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, *args: object) -> None:
        pass


def serve() -> tuple[http.server.ThreadingHTTPServer, str]:
    httpd = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(Handler, directory=str(HERE))
    )
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://localhost:{httpd.server_address[1]}"


def run(page_path: str, browsers: list[str], timeout_ms: int = 600_000) -> dict[str, object]:
    httpd, base = serve()
    out: dict[str, object] = {}
    try:
        with sync_playwright() as p:
            for name in browsers:
                try:
                    if PERSISTENT:
                        # A profile on disk: WebKit has no OPFS in an ephemeral context.
                        ctx = getattr(p, name).launch_persistent_context(
                            tempfile.mkdtemp(prefix=f"spike-b-{name}-"), headless=True
                        )
                        browser = ctx.browser or ctx
                    else:
                        browser = getattr(p, name).launch(headless=True)
                        ctx = browser.new_context()
                except Exception as e:
                    out[name] = {"ok": False, "launch_error": str(e).splitlines()[0]}
                    continue
                page = ctx.new_page()
                logs: list[str] = []
                page.on("console", lambda m, logs=logs: logs.append(m.text))
                page.goto(f"{base}/{page_path}")
                try:
                    page.wait_for_function("window.result !== undefined", timeout=timeout_ms)
                    res = page.evaluate("window.result")
                except Exception as e:
                    res = {
                        "ok": False,
                        "error": str(e).splitlines()[0],
                        "log": page.evaluate("window.log ? window.log.slice(-15) : null"),
                    }
                res["browser_version"] = getattr(browser, "version", "")
                res["persistent_context"] = PERSISTENT
                if logs:
                    res["console"] = logs[-20:]
                out[name] = res
                (ctx if PERSISTENT else browser).close()
    finally:
        httpd.shutdown()
    return out


if __name__ == "__main__":
    names = sys.argv[2:] or ["chromium", "firefox", "webkit"]
    print(json.dumps(run(sys.argv[1], names), indent=2))
