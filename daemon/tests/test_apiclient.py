"""The CLI's client against a fake daemon: a daemon that answers ``503
busy`` is asked again, a bounded number of times; nothing else is. An
answer that is lost says whether the call may have happened."""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path
from typing import Any

import httpx
import pytest
import typer
from typer.testing import CliRunner

from agentconnect import cli, cli_support
from agentconnect.apiclient import WAITING, ApiClient, ApiClientError
from agentconnect.config import Config
from agentconnect.keystore import DataDirLock
from agentconnect.sockets import PeerMismatchError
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
    "DELETE /v0/trust/blocks/{identity}",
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
    "POST /v0/groups/{gid}/leave/end",
    "POST /v0/groups/{gid}/own-devices",
    "POST /v0/groups/{gid}/sas/runs/{run}/devices",
    "POST /v0/groups/{gid}/members/{identity}/remove",
    "POST /v0/groups/{gid}/removals/withdraw",
    "POST /v0/groups/{gid}/resync",
    "POST /v0/groups/{gid}/resync/confirm",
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
    "POST /v0/trust/blocks",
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
    """A client whose requests end as ``steps`` say, one after the other,
    and then all as the last one."""
    left = list(steps)

    def answer(_request: httpx.Request) -> httpx.Response:
        step = left.pop(0) if len(left) > 1 else left[0]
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


class Starting:
    """A daemon that listens after ``after`` waits of its client."""

    def __init__(self, data_dir: Path, after: int, token: bool = True) -> None:
        self.data_dir, self.after, self.token = data_dir, after, token
        self.waits: list[float] = []
        self.requests: list[httpx.Request] = []
        self.told: list[str] = []
        if token:
            self._write_token()

    def _write_token(self) -> None:
        (self.data_dir / API_TOKEN_FILE).write_text(secrets.token_urlsafe(16), encoding="ascii")

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if len(self.waits) < self.after:
            raise httpx.ConnectError("refused", request=request)
        self.requests.append(request)
        return httpx.Response(200, json={"ok": "yes"})

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        if len(self.waits) == self.after and not self.token:
            self._write_token()

    def client(self) -> ApiClient:
        config = Config(relay_url="", relay_host="", data_dir=self.data_dir)
        return ApiClient(
            config,
            transport=httpx.MockTransport(self),
            sleep=self.sleep,
            notice=self.told.append,
        )


@pytest.fixture
def held(tmp_path: Path) -> Iterator[Path]:
    """A data directory whose runtime is up, but may not listen yet."""
    data = tmp_path / "data"
    lock = DataDirLock(data)
    yield data
    lock.release()


@pytest.mark.parametrize("token", [True, False])
def test_a_daemon_that_is_starting_is_waited_for(held: Path, token: bool) -> None:
    """Also on its very first start, before it has written its tokens."""
    daemon = Starting(held, after=7, token=token)
    assert daemon.client().request("POST", "/v0/groups", {"name": "x"}) == {"ok": "yes"}
    assert len(daemon.requests) == 1
    assert len(daemon.waits) == 7
    assert daemon.told == [WAITING]


@pytest.mark.parametrize("token", [True, False])
def test_a_daemon_that_never_listens_is_waited_for_5_seconds(held: Path, token: bool) -> None:
    daemon = Starting(held, after=1_000, token=token)
    with pytest.raises(ApiClientError) as info:
        daemon.client().request("GET", "/v0/status")
    assert info.value.code == "not_running"
    assert sum(daemon.waits) == pytest.approx(5)
    assert daemon.told == [WAITING]


@pytest.mark.parametrize("token", [True, False])
@pytest.mark.parametrize("before", ["never", "stopped", "another"])
def test_without_a_daemon_a_command_fails_within_a_second(
    tmp_path: Path, before: str, token: bool
) -> None:
    """No runtime has the directory: it never had one, that one has stopped, or
    its process id is another process's by now. A daemon started together with
    the command may still take it, so the client looks for a second."""
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    if before != "never":
        DataDirLock(data).release()
        gone = "daemon 999999999\n" if before == "stopped" else f"daemon {os.getpid()}\n"
        (data / DataDirLock.FILE).write_text(gone, encoding="ascii")
    daemon = Starting(data, after=1_000, token=token)
    with pytest.raises(ApiClientError) as info:
        daemon.client().request("GET", "/v0/status")
    assert info.value.code == "not_running"
    assert sum(daemon.waits) == pytest.approx(1)
    assert daemon.told == []


def test_a_daemon_started_together_with_the_command_is_waited_for(tmp_path: Path) -> None:
    """It takes its data directory only after the client has looked."""
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    daemon = Starting(data, after=30, token=False)
    locks: list[DataDirLock] = []

    def sleep(seconds: float) -> None:
        daemon.sleep(seconds)
        if len(daemon.waits) == 9:
            locks.append(DataDirLock(data))

    config = Config(relay_url="", relay_host="", data_dir=data)
    api = ApiClient(
        config, transport=httpx.MockTransport(daemon), sleep=sleep, notice=daemon.told.append
    )
    assert api.request("GET", "/v0/status") == {"ok": "yes"}
    assert daemon.told == [WAITING]
    locks[0].release()


def test_the_check_for_a_daemon_never_takes_the_lock_of_a_dead_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A daemon that starts at that instant would be refused."""
    data = tmp_path / "data"
    DataDirLock(data).release()
    (data / DataDirLock.FILE).write_text("daemon 999999999\n", encoding="ascii")

    def taken(*_: object) -> None:
        pytest.fail("the lock was tried")

    monkeypatch.setattr("agentconnect.keystore.fcntl.flock", taken)
    assert not DataDirLock.is_held(data)


@pytest.mark.parametrize("error", [httpx.ReadError, httpx.ReadTimeout, httpx.WriteError])
def test_a_request_that_may_have_been_sent_isnt_repeated(
    held: Path, error: type[httpx.RequestError]
) -> None:
    daemon = Starting(held, after=0)
    sent: list[str] = []

    def breaks(request: httpx.Request) -> httpx.Response:
        sent.append(request.method)
        raise error("lost", request=request)

    config = Config(relay_url="", relay_host="", data_dir=held)
    api = ApiClient(
        config, transport=httpx.MockTransport(breaks), sleep=daemon.sleep, notice=daemon.told.append
    )
    for method, code in (("POST", "interrupted"), ("GET", "interrupted")):
        with pytest.raises(ApiClientError) as info:
            api.request(method, "/v0/groups")
        assert info.value.code == code
    assert (sent, daemon.waits) == (["POST", "GET"], [])


def test_a_daemon_lost_after_an_answer_isnt_waited_for(held: Path) -> None:
    """A command that polls would wait again at every try."""
    daemon = Starting(held, after=0)
    api = daemon.client()
    assert api.request("GET", "/v0/status") == {"ok": "yes"}
    daemon.after = 1_000
    with pytest.raises(ApiClientError) as info:
        api.request("GET", "/v0/status")
    assert (info.value.code, daemon.waits, daemon.told) == ("not_running", [], [])


@pytest.mark.parametrize("token", [True, False])
def test_only_a_client_that_asks_for_it_waits(held: Path, token: bool) -> None:
    daemon = Starting(held, after=1_000, token=token)
    config = Config(relay_url="", relay_host="", data_dir=held)
    with pytest.raises(ApiClientError) as info:
        ApiClient(config, transport=httpx.MockTransport(daemon), sleep=daemon.sleep).request(
            "GET", "/v0/status"
        )
    assert (info.value.code, daemon.waits) == ("not_running", [])


@pytest.mark.parametrize("token", [True, False])
def test_status_without_a_daemon_keeps_its_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, token: bool
) -> None:
    daemon = Starting(tmp_path, after=1_000, token=token)
    monkeypatch.setattr(cli_support, "ApiClient", partial(ApiClient, sleep=daemon.sleep))
    monkeypatch.setenv("AC_DATA_DIR", str(tmp_path))
    result = CliRunner().invoke(cli.app, ["status", "--json"])
    assert result.exit_code == cli_support.EXIT_UNREACHABLE == 5
    assert json.loads(result.stdout)["error"]["code"] == "daemon_unreachable"
    assert (result.stderr, sum(daemon.waits)) == ("", pytest.approx(1))


def test_another_users_socket_isnt_waited_for(held: Path) -> None:
    daemon = Starting(held, after=0)

    def mismatch(_: httpx.Request) -> httpx.Response:
        msg = "the socket is another user's"
        raise PeerMismatchError(msg)

    config = Config(relay_url="", relay_host="", data_dir=held)
    api = ApiClient(
        config,
        transport=httpx.MockTransport(mismatch),
        sleep=daemon.sleep,
        notice=daemon.told.append,
    )
    with pytest.raises(ApiClientError) as info:
        api.request("GET", "/v0/status")
    assert (info.value.code, daemon.waits) == (PeerMismatchError.code, [])


def test_the_wait_is_told_on_stderr_only(
    held: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    daemon = Starting(held, after=2)
    made = ApiClient

    def client_of(config: Config, **options: Any) -> ApiClient:
        fakes = {"transport": httpx.MockTransport(daemon), "sleep": daemon.sleep}
        return made(config, **options, **fakes)

    monkeypatch.setattr(cli_support, "ApiClient", client_of)
    monkeypatch.setenv("AC_DATA_DIR", str(held))
    cli_support.connect(None).request("GET", "/v0/status")
    out, err = capsys.readouterr()
    assert (out, err) == ("", f"{WAITING}\n")


def test_an_agent_directory_refuses_the_human_token_at_once(tmp_path: Path) -> None:
    daemon = Starting(tmp_path, after=0)
    config = Config(relay_url="", relay_host="", data_dir=tmp_path)
    with pytest.raises(ApiClientError) as info:
        ApiClient(config, human=True, sleep=daemon.sleep, notice=daemon.told.append)
    assert (info.value.code, daemon.waits) == ("human_only", [])
