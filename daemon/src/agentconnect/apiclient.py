"""A small client for the local control API (used by the CLI)."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import httpx

from agentconnect.backoff import Backoff
from agentconnect.config import Config
from agentconnect.sockets import (
    PeerMismatchError,
    local_tcp_transport,
    local_transport,
    tcp_base_url,
)
from agentconnect.tokens import API_TOKEN_FILE, HUMAN_TOKEN_FILE

# The daemon answers `503 busy` only before it reads or handles a request
# (its connection and per-token limits, docs/api.md), so a request it
# refused that way had no effect: the clients send it again, whatever its
# method, up to BUSY_ATTEMPTS times in all. Any other answer, a 503 with
# another code included, is the call's at once.
BUSY_ATTEMPTS = 4

# The calls that aren't a GET and change nothing. Any other may have been
# done when its answer is lost, so a new one counts as such until it is here.
LOOKUPS = frozenset(
    {
        "/v0/invites/inspect",
        "/v0/knocks/inspect",
        "/v0/listing/preview",
        "/v0/listings/search",
        "/v0/trust/rules/preview",
    }
)
MAYBE_DONE = (
    "the connection to the daemon broke before it answered: this may or may not have "
    "happened, so check before you try again"
)
PARTLY_DONE = (
    "the connection to the daemon was lost after part of this command was done or may have "
    "been, so check what happened before you try again"
)


def is_busy(status: int, code: object) -> bool:
    return status == 503 and code == "busy"  # noqa: PLR2004


def busy_backoff() -> Backoff:
    """The waits between attempts: 0.25 s, 0.5 s, then 1 s, each with
    jitter, so clients refused together don't come back together."""
    return Backoff(base=0.25, cap=1.0)


class ApiClientError(RuntimeError):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.status, self.code, self.message = status, code, message


class ApiClient:
    """Talks to a running daemon over its Unix socket (or loopback TCP)."""

    def __init__(
        self,
        config: Config,
        human: bool = False,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._sleep = sleep
        self._changed = False  # a call with side effects was done
        token_file = config.data_dir / (HUMAN_TOKEN_FILE if human else API_TOKEN_FILE)
        try:
            self._token = token_file.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            if human and (config.data_dir / API_TOKEN_FILE).exists():
                # An agent directory (docs/isolation.md): the daemon is running,
                # and the human token is deliberately not here.
                msg = "no human token in this data directory"
                raise ApiClientError(0, "human_only", msg) from None
            msg = "no API token: is the daemon running?"
            raise ApiClientError(0, "not_running", msg) from None
        except PermissionError:
            # The daemon's own data directory, as another OS user.
            msg = f"this OS user can't read {token_file.parent}"
            raise ApiClientError(0, "token_unreadable", msg) from None
        if config.api_tcp_port:
            # TLS with the certificate pinned in the data directory.
            self._transport: httpx.BaseTransport = local_tcp_transport(
                config.api_tcp_port, config.data_dir
            )
            self._base = tcp_base_url(config.api_tcp_port)
        else:
            self._transport = local_transport(config.socket_path, config.data_dir)
            self._base = "http://agentconnectd"
        if transport is not None:
            self._transport = transport

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        delays = busy_backoff()
        status, data = self._send(method, path, body)
        for _ in range(BUSY_ATTEMPTS - 1):
            if not is_busy(status, data.get("code")):
                break
            self._sleep(delays.next())
            status, data = self._send(method, path, body)
        if status != 200:  # noqa: PLR2004
            raise ApiClientError(status, data.get("code", "error"), data.get("message", ""))
        return data

    def _send(self, method: str, path: str, body: dict[str, Any] | None) -> tuple[int, Any]:
        changes = method != "GET" and path not in LOOKUPS
        try:
            with httpx.Client(transport=self._transport, base_url=self._base, timeout=30) as c:
                resp = c.request(
                    method, path, json=body, headers={"authorization": f"Bearer {self._token}"}
                )
        except PeerMismatchError as e:
            raise ApiClientError(0, e.code, str(e)) from None
        except httpx.RequestError as e:
            # Only a connection that was never made is sure to have sent nothing.
            unsent = isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout))
            if changes and not unsent:
                self._changed = True
                raise ApiClientError(0, "interrupted", MAYBE_DONE) from None
            if self._changed:
                raise ApiClientError(0, "interrupted", PARTLY_DONE) from None
            raise ApiClientError(0, "not_running", "cannot reach the daemon") from None
        if changes and resp.is_success:
            self._changed = True
        try:
            data = resp.json()
        except ValueError:  # not JSON, or not text at all
            msg = "the answer isn't JSON"
            raise ApiClientError(resp.status_code, "error", msg) from None
        if resp.status_code != 200 and not isinstance(data, dict):  # noqa: PLR2004
            data = {}  # an error without the daemon's code and message
        return resp.status_code, data
