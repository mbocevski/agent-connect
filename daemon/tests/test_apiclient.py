"""The CLI's client against a fake daemon: a daemon that answers ``503
busy`` is asked again, a bounded number of times; nothing else is."""

from __future__ import annotations

import secrets
from pathlib import Path

import httpx
import pytest

from agentconnect.apiclient import ApiClient, ApiClientError
from agentconnect.config import Config
from agentconnect.tokens import API_TOKEN_FILE

BUSY = {"code": "busy", "message": "too many unfinished requests"}


class Daemon:
    """Answers ``503 busy`` ``busy`` times, then ``status`` and ``body``."""

    def __init__(self, busy: int, status: int = 200, body: dict[str, str] | None = None) -> None:
        self.busy, self.status, self.body = busy, status, body or {"ok": "yes"}
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.busy > 0:
            self.busy -= 1
            return httpx.Response(503, json=BUSY)
        return httpx.Response(self.status, json=self.body)


def client(tmp_path: Path, daemon: Daemon, sleeps: list[float]) -> ApiClient:
    (tmp_path / API_TOKEN_FILE).write_text(secrets.token_urlsafe(16) + "\n", encoding="ascii")
    config = Config(relay_url="", relay_host="", data_dir=tmp_path)
    return ApiClient(config, transport=httpx.MockTransport(daemon), sleep=sleeps.append)


def within_backoff(delays: list[float]) -> bool:
    """Each wait is the step's (0.25 s, 0.5 s, 1 s) with jitter: from half
    of it to all of it."""
    steps = [0.25, 0.5, 1.0]
    return all(steps[i] / 2 <= d <= steps[i] for i, d in enumerate(delays))


def test_a_busy_daemon_is_asked_again(tmp_path: Path) -> None:
    """The daemon answers ``busy`` before it reads or handles a request, so
    any request is sent again after a backoff, and the answer that follows
    is the call's."""
    daemon, sleeps = Daemon(busy=2), []
    reply = client(tmp_path, daemon, sleeps).request("POST", "/v0/groups/g1/messages", {"x": 1})
    assert reply == {"ok": "yes"}
    assert len(daemon.requests) == 3
    assert all(r.content == daemon.requests[0].content for r in daemon.requests)
    assert len(sleeps) == 2
    assert within_backoff(sleeps)


def test_a_daemon_that_stays_busy_ends_in_busy(tmp_path: Path) -> None:
    daemon, sleeps = Daemon(busy=1_000), []
    with pytest.raises(ApiClientError) as info:
        client(tmp_path, daemon, sleeps).request("GET", "/v0/status")
    assert (info.value.status, info.value.code) == (503, "busy")
    assert len(daemon.requests) == 4
    assert len(sleeps) == 3
    assert within_backoff(sleeps)


@pytest.mark.parametrize(
    ("status", "code"),
    [(403, "human_only"), (404, "not_found"), (503, "not_running"), (429, "busy")],
)
def test_only_busy_is_asked_again(tmp_path: Path, status: int, code: str) -> None:
    """Any other answer, a 503 with another code included, is the call's at
    once: only ``503 busy`` says the daemon never handled the request."""
    daemon, sleeps = Daemon(busy=0, status=status, body={"code": code, "message": "no"}), []
    with pytest.raises(ApiClientError) as info:
        client(tmp_path, daemon, sleeps).request("GET", "/v0/status")
    assert (info.value.status, info.value.code) == (status, code)
    assert len(daemon.requests) == 1
    assert sleeps == []


@pytest.mark.parametrize(
    ("status", "content"),
    [
        (503, b"Service Unavailable"),
        (500, b""),
        (502, b"<html>bad gateway</html>"),
        (500, b"\xff\xfe\x00"),
        (500, b'["not", "an", "object"]'),
        (200, b"OK"),
    ],
)
def test_an_answer_that_isnt_json_is_an_api_error(
    tmp_path: Path, status: int, content: bytes
) -> None:
    """Whatever answers on the socket, a body that isn't a JSON object
    (a bare 503 from a proxy, say) is the client's own error with the
    status and the generic code, never a parse traceback, and isn't asked
    again."""
    requests: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(status, content=content)

    (tmp_path / API_TOKEN_FILE).write_text(secrets.token_urlsafe(16) + "\n", encoding="ascii")
    config = Config(relay_url="", relay_host="", data_dir=tmp_path)
    sleeps: list[float] = []
    api = ApiClient(config, transport=httpx.MockTransport(answer), sleep=sleeps.append)
    with pytest.raises(ApiClientError) as info:
        api.request("GET", "/v0/status")
    assert (info.value.status, info.value.code) == (status, "error")
    assert len(requests) == 1
    assert sleeps == []
