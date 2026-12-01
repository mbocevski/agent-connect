"""What `agentconnect trust rule` prints, asks and refuses, against a stand-in
for the daemon's API. ``test_cli_commands.py`` covers which token each uses."""

from __future__ import annotations

import json
from typing import Any

import pytest
from typer.testing import CliRunner

from agentconnect import cli

runner = CliRunner()

RULE: dict[str, Any] = {
    "name": "r1",
    "kind": "fake",
    "enabled": True,
    "created_at": 1,
    "changed_at": 1,
    "caps": {"new_per_hour": 1, "new_per_day": 2, "open_at_once": 3, "lifetime_secs": None},
    "profile": "standard",
    "purpose": None,
    "fields": {},
}
PREVIEW = {
    "action": "enable",
    "name": "r1",
    "before": {**RULE, "enabled": False},
    "after": RULE,
    "widens": False,
    "hash": "h1",
}


class Daemon:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.routes: dict[str, Any] = {}
        self.calls: list[tuple[str, Any]] = []
        monkeypatch.setattr(cli, "connect", lambda _config, human=False: self)

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        self.calls.append((f"{method} {path}", body))
        return self.routes[f"{method} {path}"]

    def changed(self) -> list[tuple[str, Any]]:
        """The requests that change a rule."""
        return [c for c in self.calls if not c[0].startswith("GET ") and "preview" not in c[0]]


@pytest.fixture
def daemon(monkeypatch: pytest.MonkeyPatch) -> Daemon:
    return Daemon(monkeypatch)


def run(*args: str, input: str | None = None) -> Any:
    return runner.invoke(cli.app, ["trust", "rule", *args], input=input)


def test_a_rule_is_shown_with_its_caps_lifetime_and_purpose(daemon: Daemon) -> None:
    daemon.routes["GET /v0/trust/rules/r1"] = {
        **RULE,
        "enabled": False,
        "caps": {**RULE["caps"], "lifetime_secs": 3600},
        "purpose": "on call\x1b[2J",
    }
    out = run("show", "r1").stdout
    assert "r1  fake, disabled, standard" in out
    assert "1 an hour, 2 a day, 3 at once, lifetime 3600 s" in out
    assert "purpose  on call" in out
    assert "\x1b" not in out
    as_json = run("show", "r1", "--json")
    assert json.loads(as_json.stdout)["purpose"] == "on call\x1b[2J"


def test_the_list_says_when_there_are_no_rules(daemon: Daemon) -> None:
    daemon.routes["GET /v0/trust/rules"] = {"rules": []}
    assert run("list").stdout == "No standing rules.\n"
    daemon.routes["GET /v0/trust/rules"] = {"rules": [RULE]}
    out = run("list").stdout
    assert "r1  fake, enabled, standard" in out
    assert "no lifetime" in out
    assert "No standing rules" not in out


@pytest.mark.parametrize(
    ("args", "why"),
    [
        (("--lifetime", "soon"), "--lifetime is seconds, or none"),
        (("--fields", "{not json"), "--fields must be JSON"),
        ((), "name at least one setting to change"),
    ],
)
def test_a_change_that_cant_be_sent_is_refused_before_the_daemon_hears_of_it(
    daemon: Daemon, args: tuple[str, ...], why: str
) -> None:
    result = run("change", "r1", *args, "--yes")
    assert result.exit_code == 2
    assert why in result.output
    assert daemon.calls == []


def test_a_change_sends_the_whole_of_the_caps_and_says_it_was_made(daemon: Daemon) -> None:
    daemon.routes |= {
        "GET /v0/trust/rules/r1": RULE,
        "POST /v0/trust/rules/preview": {**PREVIEW, "action": "change"},
        "POST /v0/trust/rules": RULE,
    }
    result = run("change", "r1", "--lifetime", "none", "--new-per-day", "5", "--yes")
    assert result.exit_code == 0, result.output
    assert result.stdout.endswith("Changed r1.\n")
    assert daemon.changed()[0][1]["caps"] == {**RULE["caps"], "new_per_day": 5}


@pytest.mark.parametrize(
    ("args", "route", "said"),
    [
        (("enable", "r1", "--yes"), "POST /v0/trust/rules", "Enabled r1."),
        (("disable", "r1"), "POST /v0/trust/rules/r1/disable", "Disabled r1."),
        (("remove", "r1", "--yes"), "DELETE /v0/trust/rules/r1", "Removed r1."),
    ],
)
def test_each_change_confirms_what_was_done(
    daemon: Daemon, args: tuple[str, ...], route: str, said: str
) -> None:
    daemon.routes |= {"POST /v0/trust/rules/preview": PREVIEW, route: RULE}
    result = run(*args)
    assert result.exit_code == 0, result.output
    assert result.stdout.endswith(f"{said}\n")
    assert [c[0] for c in daemon.changed()] == [route]


@pytest.mark.parametrize(
    "args", [("disable", "r1", "--end-connections"), ("remove", "r1")], ids=["disable", "remove"]
)
def test_answering_no_changes_nothing(daemon: Daemon, args: tuple[str, ...]) -> None:
    result = run(*args, input="n\n")
    assert result.exit_code == 3, result.output
    assert "nothing changed" in result.output
    assert daemon.calls == []


def test_disabling_and_ending_connections_says_so_to_the_daemon_once_agreed(
    daemon: Daemon,
) -> None:
    daemon.routes["POST /v0/trust/rules/r1/disable"] = {**RULE, "enabled": False}
    result = run("disable", "r1", "--end-connections", input="y\n")
    assert result.exit_code == 0, result.output
    assert daemon.calls == [("POST /v0/trust/rules/r1/disable", {"end_connections": True})]


OPEN_RULE = {
    **RULE,
    "name": "door",
    "kind": "open",
    "profile": "restricted",
    "fields": {"directory": "directory.example.org", "name": "helper"},
}
PROBING = "Assume you are being probed: keep the caps and the lifetime tight."


def test_adding_an_open_door_shows_the_probing_warning_and_opens_this_daemons_listing(
    daemon: Daemon,
) -> None:
    daemon.routes |= {
        "GET /v0/listing": {"listing": {"directory": "directory.example.org", "name": "helper"}},
        "POST /v0/trust/rules/preview": {
            **PREVIEW,
            "action": "create",
            "before": None,
            "after": OPEN_RULE,
            "widens": True,
            "notes": [PROBING],
        },
        "POST /v0/trust/rules": OPEN_RULE,
    }
    result = run("add", "open", "door", "--new-per-hour", "2", "--purpose", "help", input="y\n")
    assert result.exit_code == 0, result.output
    assert PROBING in result.output
    body = daemon.changed()[0][1]
    assert body["kind"] == "open"
    assert body["fields"] == OPEN_RULE["fields"]
    assert body["caps"] == {
        "new_per_hour": 2,
        "new_per_day": 24,
        "open_at_once": 16,
        "lifetime_secs": 86_400,
    }
    # Scripted: --yes and --json work, and the JSON carries the notes too.
    daemon.calls.clear()
    result = run("add", "open", "door", "--listing", "d.example.org/a/x", "--yes", "--json")
    assert result.exit_code == 0, result.output
    assert daemon.changed()[0][1]["fields"] == {"directory": "d.example.org", "name": "x"}
    assert json.loads(result.stdout)["notes"] == [PROBING]


@pytest.mark.parametrize("listing", ["nothing-here", "/a/x", "host/a/"])
def test_a_bad_listing_is_refused_before_the_daemon_hears_of_it(
    daemon: Daemon, listing: str
) -> None:
    result = run("add", "open", "door", "--listing", listing, "--yes")
    assert result.exit_code == 2
    assert daemon.calls == []


def test_an_open_door_needs_a_listing(daemon: Daemon) -> None:
    daemon.routes["GET /v0/listing"] = {"listing": None}
    result = run("add", "open", "door", "--yes")
    assert result.exit_code == 2
    assert "no listing" in result.output


def test_disabling_with_withdraw_says_so_to_the_daemon(daemon: Daemon) -> None:
    daemon.routes["POST /v0/trust/rules/door/disable"] = {**OPEN_RULE, "withdrawal": None}
    result = run("disable", "door", "--withdraw-listing")
    assert result.exit_code == 0, result.output
    assert daemon.calls == [("POST /v0/trust/rules/door/disable", {"withdraw_listing": True})]
