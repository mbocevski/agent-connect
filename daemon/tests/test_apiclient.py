"""The CLI's client against a fake daemon: a daemon that answers ``503
busy`` is asked again, a bounded number of times; nothing else is. An
answer that is lost says whether the call may have happened."""

from __future__ import annotations

import contextlib
import json
import re
import secrets
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
import typer

from agentconnect import cli_support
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


# -- an answer that is lost ----------------------------------------------------------

ROUTES = json.loads(
    (Path(__file__).parents[2] / "runtime/src/api_server/routes.json").read_text(encoding="utf-8")
)
#: The calls that aren't a GET and change nothing: safe to repeat.
LOOKUPS = {
    "POST /v0/invites/inspect",
    "POST /v0/knocks/inspect",
    "POST /v0/listing/preview",
    "POST /v0/listings/search",
    "POST /v0/trust/rules/preview",
}
#: The calls with side effects: repeating one may do it twice.
EFFECTS = {
    "DELETE /v0/invites/{invite_id}",
    "DELETE /v0/trust/rules/{name}",
    "POST /v0/approvals/messages/{hid}/approve",
    "POST /v0/approvals/messages/{hid}/reject",
    "POST /v0/approvals/{rid}/approve",
    "POST /v0/approvals/{rid}/reject",
    "POST /v0/deliveries/ack",
    "POST /v0/deliveries/release",
    "POST /v0/groups",
    "POST /v0/groups/{gid}/floor",
    "POST /v0/groups/{gid}/introductions",
    "POST /v0/groups/{gid}/invites",
    "POST /v0/groups/{gid}/leave",
    "POST /v0/groups/{gid}/members/{identity}/remove",
    "POST /v0/groups/{gid}/members/{identity}/role",
    "POST /v0/groups/{gid}/members/{identity}/sas",
    "POST /v0/groups/{gid}/members/{identity}/verify",
    "POST /v0/groups/{gid}/messages",
    "POST /v0/groups/{gid}/owner",
    "POST /v0/groups/{gid}/policy",
    "POST /v0/groups/{gid}/safety",
    "POST /v0/groups/{gid}/sas/mismatch",
    "POST /v0/groups/{gid}/sas/runs/{run}/cancel",
    "POST /v0/groups/{gid}/sas/runs/{run}/labels",
    "POST /v0/groups/{gid}/sas/runs/{run}/peer-started",
    "POST /v0/groups/{gid}/stay",
    "POST /v0/groups/{gid}/succession/present",
    "POST /v0/groups/{gid}/succession/vote",
    "POST /v0/groups/{gid}/succession/withdraw",
    "POST /v0/invites/accept",
    "POST /v0/knocks",
    "POST /v0/listing/publish",
    "POST /v0/listing/withdraw",
    "POST /v0/trust/agent-introductions",
    "POST /v0/trust/claim-domain",
    "POST /v0/trust/connections/revoke",
    "POST /v0/trust/connections/revoke-introduced",
    "POST /v0/trust/rules",
    "POST /v0/trust/rules/{name}/disable",
    "PUT /v0/groups/{gid}/adapters",
}
NEVER_SENT = [httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout]
MAYBE_SENT = [
    httpx.WriteError,  # the connection broke while the request was written
    httpx.WriteTimeout,
    httpx.ReadError,
    httpx.ReadTimeout,
    httpx.CloseError,
    httpx.RemoteProtocolError,
    httpx.DecodingError,
]


def path_of(route: str) -> tuple[str, str]:
    method, path = route.split(" ")
    return method, re.sub(r"\{\w+\}", "x1", path)


def losing(tmp_path: Path, *steps: httpx.Response | type[httpx.RequestError]) -> ApiClient:
    """A client whose requests end as ``steps`` say, one after the other."""
    left = list(steps)

    def answer(_request: httpx.Request) -> httpx.Response:
        step = left.pop(0)
        if isinstance(step, httpx.Response):
            return step
        raise step("lost")

    (tmp_path / API_TOKEN_FILE).write_text(secrets.token_urlsafe(16) + "\n", encoding="ascii")
    config = Config(relay_url="", relay_host="", data_dir=tmp_path)
    return ApiClient(config, transport=httpx.MockTransport(answer), sleep=lambda _s: None)


def ended(
    capsys: pytest.CaptureFixture[str], as_json: bool, call: Callable[[], object]
) -> tuple[int, str]:
    """How a command that makes ``call`` ends: its exit code and its output."""
    with pytest.raises(typer.Exit) as e, cli_support.guard(as_json):
        call()
    out = capsys.readouterr()
    return e.value.exit_code, out.out if as_json else out.err


def test_every_call_is_a_lookup_or_has_effects() -> None:
    """A route added to the local API has to be put in one of the two."""
    changing = {f"{r['method']} {r['path']}" for r in ROUTES if r["method"] != "GET"}
    assert not LOOKUPS & EFFECTS
    assert changing == LOOKUPS | EFFECTS


@pytest.mark.parametrize("route", sorted(EFFECTS))
def test_a_call_with_effects_that_lost_its_answer_may_have_happened(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], route: str
) -> None:
    """The daemon may have acted on it: not "cannot reach the daemon", whose
    exit code tells a script that it may try again."""
    method, path = path_of(route)
    for lost in MAYBE_SENT:
        with pytest.raises(ApiClientError) as e:
            losing(tmp_path, lost).request(method, path, {})
        assert e.value.code == "interrupted", lost
        assert "may or may not have happened" in e.value.message
    code, text = ended(
        capsys, False, lambda: losing(tmp_path, httpx.ReadError).request(method, path, {})
    )
    assert code == cli_support.EXIT_FAILED
    assert "may or may not have happened" in text
    assert "cannot reach the daemon" not in text
    code, text = ended(
        capsys, True, lambda: losing(tmp_path, httpx.ReadError).request(method, path, {})
    )
    assert (code, json.loads(text)["error"]["code"]) == (cli_support.EXIT_FAILED, "interrupted")


@pytest.mark.parametrize("lost", NEVER_SENT)
@pytest.mark.parametrize("route", sorted(EFFECTS))
def test_a_call_that_never_reached_the_daemon_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], route: str, lost: type[httpx.RequestError]
) -> None:
    method, path = path_of(route)
    code, text = ended(capsys, True, lambda: losing(tmp_path, lost).request(method, path, {}))
    assert code == cli_support.EXIT_UNREACHABLE
    assert json.loads(text)["error"]["code"] == "daemon_unreachable"


@pytest.mark.parametrize("lost", NEVER_SENT + MAYBE_SENT)
@pytest.mark.parametrize("route", sorted(LOOKUPS | {"GET /v0/groups", "GET /v0/events"}))
def test_a_lookup_that_lost_its_answer_is_the_plain_refusal(
    tmp_path: Path, route: str, lost: type[httpx.RequestError]
) -> None:
    method, path = path_of(route)
    with pytest.raises(ApiClientError) as e:
        losing(tmp_path, lost).request(method, path, None if method == "GET" else {})
    assert (e.value.code, e.value.message) == ("not_running", "cannot reach the daemon")


@pytest.mark.parametrize("lost", [httpx.ConnectError, httpx.ReadError])
def test_a_command_that_did_something_never_ends_as_unreachable(
    tmp_path: Path, lost: type[httpx.RequestError]
) -> None:
    """A command may make more calls after its change (``join`` waits for the
    answer): losing the daemon then doesn't undo what was done."""
    api = losing(tmp_path, httpx.Response(200, json={}), lost, lost)
    api.request("POST", "/v0/invites/accept", {})
    for _ in range(2):
        with pytest.raises(ApiClientError) as e:
            api.request("GET", "/v0/events?after=0")
        assert e.value.code == "interrupted"
        assert "part of this command" in e.value.message


@pytest.mark.parametrize(
    ("path", "status"), [("/v0/invites/inspect", 200), ("/v0/invites/accept", 403)]
)
def test_a_command_that_changed_nothing_yet_ends_as_unreachable(
    tmp_path: Path, path: str, status: int
) -> None:
    api = losing(tmp_path, httpx.Response(status, json={"code": "x"}), httpx.ConnectError)
    with contextlib.suppress(ApiClientError):
        api.request("POST", path, {})
    with pytest.raises(ApiClientError) as e:
        api.request("GET", "/v0/groups")
    assert e.value.code == "not_running"
