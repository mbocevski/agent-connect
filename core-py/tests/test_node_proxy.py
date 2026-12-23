"""A node takes its proxy from the environment its host opened it with
(``environ``), never from the process's: it connects on threads of its own,
and another thread may be setting a variable at that moment, which moves the
C library's array of them (glibc before 2.41 frees the old one, and the
reader crashes)."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

import agentconnect_core as ac

#: How long the node may take to ask its proxy.
WAIT = 20


@asynccontextmanager
async def _proxy() -> AsyncGenerator[tuple[str, asyncio.Queue[bytes]]]:
    """A proxy on loopback that refuses each request: its URL, and the
    request lines it got."""
    asked: asyncio.Queue[bytes] = asyncio.Queue()

    async def refuse(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        asked.put_nowait(await reader.readline())
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        writer.close()

    server = await asyncio.start_server(refuse, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}", asked
    finally:
        server.close()


def _open(data: Path, environ: dict[str, str]) -> ac.Node:
    tables = {
        "relay": {"url": "wss://relay.example.org"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }
    return ac.Node.open(
        json.dumps(tables),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ=environ,
    )


def _in_process(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    for name in [n for n in os.environ if n.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HTTPS_PROXY", url)


@pytest.mark.parametrize("when", ["before the node opens", "while the node is open"])
async def test_the_node_takes_the_proxy_it_was_opened_with(
    when: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _proxy() as (given, asked), _proxy() as (other, unasked):
        if when == "before the node opens":
            _in_process(monkeypatch, other)
        node = _open(tmp_path / "data", {"HTTPS_PROXY": given})
        if when == "while the node is open":
            _in_process(monkeypatch, other)
        try:
            node.start()
            first = asyncio.ensure_future(asked.get())
            wrong = asyncio.ensure_future(unasked.get())
            done, late = await asyncio.wait(
                (first, wrong), timeout=WAIT, return_when=asyncio.FIRST_COMPLETED
            )
            for task in late:
                task.cancel()
            assert done == {first}
            assert first.result() == b"CONNECT relay.example.org:443 HTTP/1.1\r\n"
        finally:
            await node.stop()
