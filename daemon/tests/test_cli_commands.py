"""The lifecycle commands against a fake daemon API (no daemon, no network)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import shutil
import tempfile
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.main import get_command
from typer.testing import CliRunner

import agentconnect_core as ac
from agentconnect import cli, cli_support, role_notices
from agentconnect.apiclient import ApiClientError
from agentconnect.base64url import b64
from agentconnect.cli_json import SCHEMAS
from agentconnect.keystore import FileKeystore
from agentconnect.sas_emoji import SAS_EMOJI
from agentconnect.shapes import conforms
from agentconnect_harness.routes import check_fields

runner = CliRunner()
GID = b64(b"G" * 16)
BOB = "ac:v0:bob"
ME = "ac:v0:me"
SAS = {"decimal": "1234-5678-9012", "emoji_indices": [0, 1, 2, 3, 4, 5, 6]}
BIDI = chr(0x202E)  # right-to-left override
UNSAFE = "\x7f" + chr(0x9B) + BIDI  # DEL, a C1 control, a format character
URL = "https://relay.example/i/abc#v=0&s=xyz"  # not a secret: a fixture


@pytest.fixture(autouse=True)
def _no_agent_stays_selected() -> Iterator[None]:
    """``--agent`` is kept in the process, and other tests run in it too."""
    yield
    cli_support.select_agent(None)


def _fp_for(identity: str) -> str:
    digest = hashlib.sha256(identity.encode()).hexdigest()[:32]
    return " ".join(digest[i : i + 4] for i in range(0, 32, 4))


def _short_for(identity: str) -> str:
    digest = _fp_for(identity).replace(" ", "")[:16]
    return "-".join(digest[i : i + 4] for i in range(0, 16, 4))


def member(identity: str, *, me: bool = False, verified: bool = False) -> dict[str, Any]:
    return {
        "identity": identity,
        "fingerprint": _fp_for(identity),
        "display_name": identity[-3:],
        "display_name_verified": False,
        "role": "owner" if me else "member",
        "verified": me or verified,
        "instances": [
            {
                "instance_id": ("0" if me else "1") * 16,
                "mailbox_id": "m",
                "leaf_index": 0 if me else 1,
                "joined_epoch": 0 if me else 1,
                "self": me,
                "verified": me or verified,
                "added_by": None,
            }
        ],
        "instances_since_verified": [],
        "self": me,
    }


def group_info(*, verified: bool = False, members: int = 2, epoch: int = 1) -> dict[str, Any]:
    ms = [member(ME, me=True)] + ([member(BOB, verified=verified)] if members > 1 else [])
    return {
        "group_id": GID,
        "name": "Ops",
        "purpose": "Deploys",
        "status": "active",
        "epoch": epoch,
        "policy": {"require_verified": False},
        "out_of_sync": False,
        "out_of_sync_reason": None,
        "stale": False,
        "trust_state": {
            "self": "verified" if verified else "unverified",
            "verified_members": 1 if verified else 0,
            "members": members,
        },
        "members": ms,
        "policy_summary": {
            "invite": "owner",
            "remove": "owner",
            "max_members": 50,
            "max_agent_turns": 20,
            "freshness": None,
        },
        "floor": {
            "mode": "free",
            "pinned": False,
            "moderator": None,
            "effective_moderator": ME,
            "holder": None,
        },
        "pending_leaves": [],
    }


APPROVAL = {
    "request_id": "r1",
    "group_id": GID,
    "identity": BOB,
    "display_name": "bob" + BIDI,
    "display_name_verified": False,
    "fingerprint": "fp-bob",
    "received_at": 1000,
}
META = {
    "group_name": "Ops",
    "purpose": "Deploys",
    "inviter_name": "alice",
    "member_count": 1,
    "status": "open",
}


class FakeApi:
    """Answers by ``METHOD path`` (a value, or a callable of the body)."""

    def __init__(self, human: bool, routes: dict[str, Any], calls: list[tuple[bool, str, Any]]):
        self.human, self.routes, self.calls = human, routes, calls

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        key = f"{method} {path}"
        self.calls.append((self.human, key, body))
        check_fields(method, path, body)
        value = self.routes[key]
        if isinstance(value, list):  # successive answers
            value = value.pop(0) if len(value) > 1 else value[0]
        if isinstance(value, ApiClientError):
            raise value
        return value(body) if callable(value) else value


class Fake:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.routes: dict[str, Any] = {
            "GET /v0/groups": {
                "groups": [
                    {"group_id": GID, "name": "Ops", "status": "active", "epoch": 1, "members": 2}
                    | {"out_of_sync": False, "stale": False}
                ]
            },
            f"GET /v0/groups/{GID}": group_info(),
            "GET /v0/approvals": {"approvals": []},
            "GET /v0/events?after=0": {"events": []},
            "GET /v0/trust/connections": {"connections": []},
        }
        self.calls: list[tuple[bool, str, Any]] = []
        self.pauses: list[float] = []
        monkeypatch.setattr(
            cli, "connect", lambda _c, human=False: FakeApi(human, self.routes, self.calls)
        )
        # This user can read the human token here.
        monkeypatch.setattr(
            cli, "connect_preferring_human", lambda _c: FakeApi(True, self.routes, self.calls)
        )
        monkeypatch.setattr(cli_support, "pause", self.pauses.append)

    def run(self, *args: str, input: str | None = None) -> Any:
        """The command's result. A crash is the test's failure, not an exit code."""
        result = runner.invoke(cli.app, list(args), input=input)
        if result.exception is not None and not isinstance(result.exception, SystemExit):
            raise result.exception
        return result

    def json(self, *args: str, input: str | None = None) -> Any:
        result = self.run(*args, "--json", input=input)
        return result.exit_code, json.loads(result.stdout.splitlines()[-1])

    def posts(self, suffix: str) -> list[tuple[bool, Any]]:
        return [(h, b) for h, k, b in self.calls if k.endswith(suffix)]


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Fake:
    return Fake(monkeypatch)


# -- invites -----------------------------------------------------------------------


def test_group_create(fake: Fake) -> None:
    fake.routes["POST /v0/groups"] = lambda b: {"group_id": GID}
    code, out = fake.json("group", "create", "--purpose", "Deploys", "--name", "Ops")
    assert (code, out) == (0, {"group_id": GID, "name": "Ops", "purpose": "Deploys"})
    assert conforms(out, SCHEMAS["group create"])
    assert fake.posts("/v0/groups")[0][1] == {"name": "Ops", "purpose": "Deploys"}
    assert "Created group x" in fake.run("group", "create", "--purpose", "x").stdout


def test_invite_create_implicit_group_prints_url_and_reminder(fake: Fake) -> None:
    fake.routes["POST /v0/groups"] = {"group_id": GID}
    fake.routes[f"POST /v0/groups/{GID}/invites"] = {
        "url": URL,
        "invite_id": "abc",
        "expires_at": 5,
    }
    result = fake.run("invite", "create", "--purpose", "Deploys")
    assert result.exit_code == 0
    assert URL in result.stdout
    assert cli_support.SHARE_REMINDER in result.stdout
    assert fake.posts("/invites")[0][1] == {"ttl_secs": 86_400, "max_uses": 1}
    assert fake.posts("/v0/groups")[0][1]["name"] == "Deploys"


def test_invite_create_options_and_policy(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/invites"] = {
        "url": URL,
        "invite_id": "abc",
        "expires_at": 5,
    }
    fake.routes[f"POST /v0/groups/{GID}/policy"] = {"require_verified": True}
    code, out = fake.json(
        "invite",
        "create",
        "--group",
        GID[:6],
        "--ttl",
        "2h",
        "--max-uses",
        "3",
        "--require-verified",
    )
    assert code == 0
    assert conforms(out, SCHEMAS["invite create"])
    assert fake.posts("/invites")[0][1] == {"ttl_secs": 7200, "max_uses": 3}
    assert fake.posts("/policy")[0][1] == {"require_verified": True}


def test_a_replica_invite_uses_the_human_token_and_needs_a_group(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/invites"] = {
        "url": URL,
        "invite_id": "abc",
        "expires_at": 5,
    }
    code, out = fake.json("invite", "create", "--group", GID, "--replica")
    assert code == 0
    assert conforms(out, SCHEMAS["invite create"])
    assert out["replica"] is True
    assert "replica's host" in out["reminder"]
    assert fake.posts("/invites") == [(True, {"ttl_secs": 86400, "max_uses": 1, "replica": True})]
    shown = fake.run("invite", "create", "--group", GID, "--replica").stdout
    assert "Replica invite for group" in shown
    # A plain invite stays on the agent token and doesn't say replica.
    code, out = fake.json("invite", "create", "--group", GID)
    assert (code, out["replica"]) == (0, False)
    assert fake.posts("/invites")[-1] == (False, {"ttl_secs": 86400, "max_uses": 1})
    code, out = fake.json("invite", "create", "--replica")
    assert (code, out["error"]["code"]) == (2, "bad_args")
    pin = "device:v0:key"
    code, out = fake.json("invite", "create", "--group", GID, "--replica", "--instance", pin)
    assert (code, out["instance"]) == (0, pin)
    assert fake.posts("/invites")[-1] == (
        True,
        {"ttl_secs": 86400, "max_uses": 1, "replica": True, "instance": pin},
    )
    assert (
        f"Replica invite for {pin}"
        in fake.run("invite", "create", "--group", GID, "--replica", "--instance", pin).stdout
    )
    code, out = fake.json("invite", "create", "--group", GID, "--instance", pin)
    assert (code, out["error"]["code"]) == (2, "bad_args")


@pytest.mark.parametrize("ttl", ["soon", "8d", "0"])
def test_bad_ttl_is_a_usage_error(fake: Fake, ttl: str) -> None:
    code, out = fake.json("invite", "create", "--ttl", ttl)
    assert (code, out["error"]["code"]) == (2, "bad_ttl")


def test_purpose_with_group_is_usage_error(fake: Fake) -> None:
    assert fake.run("invite", "create", "--group", GID, "--purpose", "x").exit_code == 2


def test_revoke(fake: Fake) -> None:
    fake.routes["DELETE /v0/invites/abc"] = {"revoked": "abc"}
    assert fake.json("invite", "revoke", "abc") == (0, {"revoked": "abc"})
    assert conforms(fake.json("invite", "revoke", "abc")[1], SCHEMAS["invite revoke"])
    assert "Revoked" in fake.run("invite", "revoke", "abc").stdout


def test_a_revoke_the_relay_hasnt_confirmed_is_not_called_revoked(fake: Fake) -> None:
    fake.routes["DELETE /v0/invites/abc"] = {"revoking": "abc"}
    code, out = fake.json("invite", "revoke", "abc")
    assert (code, out) == (0, {"revoking": "abc"})
    assert conforms(out, SCHEMAS["invite revoke"])
    said = fake.run("invite", "revoke", "abc").stdout
    assert "Revoked" not in said
    assert "takes no more joins" in said


# -- accept ----------------------------------------------------------------------------


def accept_routes(fake: Fake, events: Any) -> None:
    fake.routes["POST /v0/invites/inspect"] = {"meta": META, "warning": None, "untrusted": True}
    fake.routes["POST /v0/invites/accept"] = {"invite_id": "abc", "status": "pending"}
    fake.routes["GET /v0/events?after=0"] = events


def joined(seq: int = 1) -> dict[str, Any]:
    return {
        "events": [
            {
                "seq": seq,
                "group_id": GID,
                "type": "joined",
                "data": {"invite_id": "abc"},
                "at": 1,
            }
        ]
    }


def test_accept_confirms_then_joins_and_points_at_verify(fake: Fake) -> None:
    accept_routes(fake, joined())
    result = fake.run("accept", URL, input="y\n")
    assert result.exit_code == 0, result.output
    assert "Invited by alice" in result.stdout
    # No group-wide code any more: each pair compares its own (SPEC 11).
    assert SAS_EMOJI[0][0] not in result.stdout
    assert "1234-5678-9012" not in result.stdout
    assert "different channel" in result.stdout
    assert f"agentconnect verify {GID} <member>" in result.stdout


def test_accept_declined_sends_no_join_request(fake: Fake) -> None:
    accept_routes(fake, joined())
    result = fake.run("accept", URL, input="n\n")
    # The link holds neither: the relay answered them.
    assert result.output.count("(from the relay, not verified)") == 2
    assert "claimed by the link" not in result.output
    assert result.exit_code == 3
    assert not fake.posts("/accept")
    # The relay was asked for the invite's metadata, so not "nothing was sent".
    assert "no join request was sent" in result.output


def test_accept_json_schema_and_hint(fake: Fake) -> None:
    accept_routes(fake, joined())
    code, out = fake.json("accept", URL, "--yes")
    assert code == 0
    assert out["status"] == "joined"
    assert out["hint"] == (
        "ask your human to compare the short code with each other member: "
        f"`agentconnect verify {GID} <member>` on both sides"
    )
    assert "sas" not in out
    assert conforms(out, SCHEMAS["accept (approved)"])


def test_accept_json_needs_yes(fake: Fake) -> None:
    accept_routes(fake, joined())
    code, out = fake.json("accept", URL)
    assert (code, out["error"]["code"]) == (2, "needs_yes")


def test_accept_waits_for_approval_then_times_out_pending(fake: Fake) -> None:
    accept_routes(fake, {"events": []})
    code, out = fake.json("accept", URL, "--yes", "--wait", "3")
    assert code == 0
    assert out["status"] == "pending"
    assert out["group_id"] is None
    assert conforms(out, SCHEMAS["accept (still pending)"])
    assert fake.pauses == [1.0, 1.0]
    assert "Not approved yet" in fake.run("accept", URL, "--yes", "--wait", "0").stdout


def test_accept_join_failed(fake: Fake) -> None:
    ev = {
        "seq": 1,
        "group_id": None,
        "type": "join_failed",
        "data": {"invite_id": "abc", "reason": "x"},
    }
    accept_routes(fake, {"events": [ev]})
    code, out = fake.json("accept", URL, "--yes")
    assert (code, out["error"]["code"]) == (1, "join_failed")


@pytest.mark.parametrize("status", ["exhausted", "revoked"])
def test_accept_used_or_revoked_invite_warns_loudly(fake: Fake, status: str) -> None:
    accept_routes(fake, {"events": []})
    fake.routes["POST /v0/invites/inspect"] = {
        "meta": META | {"status": status},
        "warning": cli_support.INTERCEPTION_WARNING,
    }
    result = fake.run("accept", URL, "--yes")
    assert result.exit_code == 4
    assert "may have been intercepted" in result.output
    assert not fake.posts("/accept")


def test_accept_relay_says_not_open(fake: Fake) -> None:
    accept_routes(fake, {"events": []})
    fake.routes["POST /v0/invites/inspect"] = ApiClientError(409, "invite_not_open", "gone")
    code, out = fake.json("accept", URL, "--yes")
    assert code == 4
    assert out["error"]["message"] == cli_support.INTERCEPTION_WARNING


def test_accept_expired_invite(fake: Fake) -> None:
    accept_routes(fake, {"events": []})
    fake.routes["POST /v0/invites/inspect"] = {
        "meta": META | {"status": "expired"},
        "warning": None,
    }
    assert fake.run("accept", URL, "--yes").exit_code == 1


def test_accept_other_relay_is_a_clear_refusal(fake: Fake) -> None:
    fake.routes["POST /v0/invites/inspect"] = ApiClientError(400, "wrong_relay", "elsewhere")
    result = fake.run("accept", URL, "--yes")
    assert result.exit_code == 3
    assert "different relay" in result.output
    assert "nothing was sent" in result.output
    code, out = fake.json("accept", URL, "--yes")
    assert (code, out["error"]["code"]) == (3, "wrong_relay")
    assert not fake.posts("/accept")


def test_wrong_relay_comes_from_the_error_code_not_its_message(fake: Fake) -> None:
    msg = "the invite is for a different relay"
    fake.routes["POST /v0/invites/inspect"] = ApiClientError(400, "bad_request", msg)
    code, out = fake.json("accept", URL, "--yes")
    assert (code, out["error"]["code"]) == (2, "bad_request")


def test_accept_bad_url_is_usage(fake: Fake) -> None:
    fake.routes["POST /v0/invites/inspect"] = ApiClientError(400, "bad_request", "bad url")
    assert fake.run("accept", "nonsense", "--yes").exit_code == 2


# -- groups ------------------------------------------------------------------------------


def test_groups_list_and_default(fake: Fake) -> None:
    for args in (("groups",), ("groups", "list")):
        assert GID in fake.run(*args).stdout
    code, out = fake.json("groups", "list")
    assert code == 0
    assert conforms(out, SCHEMAS["groups list"])


def test_a_stale_group_is_marked(fake: Fake) -> None:
    """SPEC 9.5: the list and the group's own view say it is stale, and
    show its freshness setting."""
    listed = fake.routes["GET /v0/groups"]["groups"][0]
    fake.routes["GET /v0/groups"] = {"groups": [listed | {"stale": True}]}
    assert "STALE" in fake.run("groups", "list").stdout
    info = fake.routes[f"GET /v0/groups/{GID}"]
    summary = info["policy_summary"] | {"freshness": {"interval": 300, "identities": 2}}
    fake.routes[f"GET /v0/groups/{GID}"] = info | {"stale": True, "policy_summary": summary}
    out = fake.run("groups", "show", GID).stdout
    assert "STALE (sends wait)" in out
    assert "beacons every 300 s, sends need 2 others heard" in out
    code, view = fake.json("groups", "show", GID)
    assert (code, view["stale"]) == (0, True)


def test_groups_show_human(fake: Fake) -> None:
    fake.routes["GET /v0/approvals"] = {"approvals": [APPROVAL]}
    out = fake.run("groups", "show", GID[:5]).stdout
    assert "0 of 1 verified" in out
    assert "Pending approvals  1" in out
    assert "1234-5678-9012" not in out
    assert "agentconnect verify" in out
    assert "owner" in out


def test_groups_show_json_hint_only_while_unverified(fake: Fake) -> None:
    _, out = fake.json("groups", "show", GID)
    assert out["hint"] is not None
    assert out["verified_summary"] == "0 of 1 verified"
    assert conforms(out, SCHEMAS["groups show"])
    fake.routes[f"GET /v0/groups/{GID}"] = group_info(verified=True)
    _, out = fake.json("groups", "show", "Ops")
    assert out["hint"] is None
    assert out["verified_summary"] == "1 of 1 verified"
    fake.routes[f"GET /v0/groups/{GID}"] = group_info(members=1)
    assert fake.json("groups", "show", GID)[1]["hint"] is None


@pytest.mark.parametrize(
    ("seconds", "said"),
    [
        (604_800, "7 days"),
        (604_799, "7 days"),
        (90_001, "1 day 2 hours"),
        (86_400, "1 day"),
        (86_399, "1 day"),
        (3_661, "1 hour 2 minutes"),
        (60, "1 minute"),
    ],
)
def test_groups_show_says_what_is_left_of_a_leave(fake: Fake, seconds: int, said: str) -> None:
    info = group_info()
    info["leaving"] = {"since": 1_700_000_000, "blocked": False, "seconds_left": seconds}
    fake.routes[f"GET /v0/groups/{GID}"] = info
    out = fake.run("groups", "show", GID).stdout
    assert f"daemon has run for {said} more." in out
    assert "hand ownership over" not in out
    _, view = fake.json("groups", "show", GID)
    assert conforms(view, SCHEMAS["groups show"])
    assert view["leaving"]["seconds_left"] == seconds


def test_groups_show_says_what_an_overdue_leave_waits_for(fake: Fake) -> None:
    for out_of_sync, said in ((False, "daemon is connected"), (True, "group is in sync again")):
        info = {**group_info(), "out_of_sync": out_of_sync}
        info["leaving"] = {"since": 1_700_000_000, "blocked": False, "seconds_left": 0}
        fake.routes[f"GET /v0/groups/{GID}"] = info
        out = fake.run("groups", "show", GID).stdout
        assert said in out
        assert "time is up" in out
        assert "agentconnect end-leave" in out


def test_groups_show_lists_instances_and_a_blocked_leave(fake: Fake) -> None:
    out = fake.run("groups", "show", GID).stdout
    assert f"instance {'0' * 16}  leaf 0  since epoch 0  (this one)" in out
    assert f"instance {'1' * 16}  leaf 1  since epoch 1" in out
    # Your own row says so, whatever its devices are.
    assert f'  ":me" [{_short_for(ME)}] (you)  owner  1 instance(s)' in out
    assert "Policy    invite owner, remove owner, at most 50 instances, 20 agent turns" in out
    assert "Floor     free, moderator none" in out
    assert "Leaving" not in out
    info = group_info()
    info["leaving"] = {"since": 1_700_000_000, "blocked": True, "seconds_left": None}
    fake.routes[f"GET /v0/groups/{GID}"] = info
    out = fake.run("groups", "show", GID).stdout
    assert "Leaving   since 2023-11-14 22:13 UTC" in out
    assert "hand ownership over" in out
    _, view = fake.json("groups", "show", GID)
    assert conforms(view, SCHEMAS["groups show"])
    assert view["leaving"] == {"since": 1_700_000_000, "blocked": True, "seconds_left": None}
    assert view["members"][0]["instances"] == [
        {
            "instance_id": "0" * 16,
            "leaf_index": 0,
            "joined_epoch": 0,
            "self": True,
            "verified": True,
            "added_by": None,
            "new_since_verified": False,
        }
    ]


def test_groups_show_names_who_keeps_succession_votes_readable(fake: Fake) -> None:
    """Only while succession is on and an instance can't open sealed votes."""
    text = "the relay could read who votes"
    _, view = fake.json("groups", "show", GID)
    assert view["succession_unsealed_by"] is None, "succession is off"
    assert text not in fake.run("groups", "show", GID).stdout
    for named in ([], [{"identity": BOB, "instance_id": "1" * 16}]):
        fake.routes[f"GET /v0/groups/{GID}"] = group_info() | {"succession_unsealed_by": named}
        _, view = fake.json("groups", "show", GID)
        assert conforms(view, SCHEMAS["groups show"])
        assert view["succession_unsealed_by"] == named
        out = fake.run("groups", "show", GID).stdout
        assert (text in out) == bool(named)
        assert (f"  {BOB} instance {'1' * 16}\n" in out) == bool(named)


@pytest.mark.parametrize(
    ("key", "lines"),
    [
        (None, []),
        ({"renewed_at": 1000, "overdue": False, "weekly": False, "paused": None}, []),
        (
            {"renewed_at": 1000, "overdue": True, "weekly": False, "paused": None},
            [f"Own key   last renewed {cli._when(1000)}, OVERDUE"],
        ),
        (
            {"renewed_at": None, "overdue": False, "weekly": False, "paused": "succession"},
            [
                "Own key   last renewed at an unknown time",
                "  not renewed daily while succession is set",
            ],
        ),
        (
            {"renewed_at": 1000, "overdue": False, "weekly": True, "paused": None},
            [
                f"Own key   last renewed {cli._when(1000)}",
                "  renewed about once a week: many old keys are kept",
            ],
        ),
        (
            {"renewed_at": 1000, "overdue": True, "weekly": False, "paused": "kept_keys"},
            [
                f"Own key   last renewed {cli._when(1000)}, OVERDUE",
                "  not renewed: too many old keys are kept",
            ],
        ),
        (
            {"renewed_at": 1000, "overdue": False, "weekly": False, "paused": "later\x1b"},
            [f"Own key   last renewed {cli._when(1000)}", "  later?"],
        ),
    ],
)
def test_groups_show_names_an_overdue_or_paused_key(
    fake: Fake, key: dict[str, Any] | None, lines: list[str]
) -> None:
    fake.routes[f"GET /v0/groups/{GID}"] = {**group_info(), "own_key": key}
    out = fake.run("groups", "show", GID).stdout.splitlines()
    at = [i for i, line in enumerate(out) if line.startswith("Own key")]
    assert [line for i in at for line in out[i : i + len(lines)]] == lines
    _, view = fake.json("groups", "show", GID)
    assert conforms(view, SCHEMAS["groups show"])
    assert view["own_key"] == key


def test_groups_show_says_that_the_owner_asked_everyone_to_leave(fake: Fake) -> None:
    for pending in (False, True):
        fake.routes[f"GET /v0/groups/{GID}"] = {**group_info(), "close_pending": pending}
        out = fake.run("groups", "show", GID).stdout
        assert ("Close     the owner asked everyone to leave" in out) == pending
        assert (f"agentconnect stay {GID}" in out) == pending
        _, view = fake.json("groups", "show", GID)
        assert conforms(view, SCHEMAS["groups show"])
        assert view["close_pending"] is pending


def test_a_change_that_waits_says_so(fake: Fake) -> None:
    base = f"POST /v0/groups/{GID}"
    changes = {
        f"{base}/policy": ("group policy", ["--floor", "moderated"], "committing"),
        f"{base}/members/{BOB}/role": ("group role", [BOB, "admin"], "committing"),
        f"{base}/owner": ("group transfer", [BOB, "--yes"], "committing"),
        f"{base}/succession/withdraw": ("group succession withdraw", [], "committing"),
        f"{base}/succession/present": ("group succession present", [], "committing"),
        f"{base}/members/{BOB}/remove": ("remove", [BOB, "--yes"], "removing"),
        f"{base}/leave": ("leave", [], "leaving"),
    }
    for route, (command, args, status) in changes.items():
        for waits in (True, False):
            fake.routes[route] = {"status": status} | ({"waiting": True} if waits else {})
            called = (*command.split(), GID, *args)
            assert (cli.WAITING in fake.run(*called).stdout) == waits, command
            code, out = fake.json(*called)
            assert (code, out["status"], out.get("waiting")) == (0, status, waits or None)
            assert conforms(out, SCHEMAS[command]), command


def test_groups_show_flags_new_instances_pending_leaves_and_the_floor(fake: Fake) -> None:
    info = group_info(verified=True)
    bob = info["members"][1]
    by = {"identity": ME, "instance_id": "0" * 16}
    new = {"instance_id": "2" * 16, "joined_epoch": 3, "verified": False, "added_by": by}
    bob["instances"].append(bob["instances"][0] | new)
    bob["instances_since_verified"] = ["2" * 16]
    info["pending_leaves"] = [{"identity": BOB, "instance_id": "1" * 16}]
    info["floor"] = {
        "mode": "moderated",
        "pinned": True,
        "moderator": BOB,
        "effective_moderator": BOB,
        "holder": ME,
    }
    fake.routes[f"GET /v0/groups/{GID}"] = info
    out = fake.run("groups", "show", GID).stdout
    assert (
        f"instance {'2' * 16}  leaf 1  since epoch 3  verified identity, NEW DEVICE: not verified\n"
        f'      let in by ":me" [{_short_for(ME)}]  instance {"0" * 16}\n'
    ) in out
    assert f"instance {'1' * 16}  leaf 1  since epoch 1  verified\n" in out
    # What the mark means, that it limits nothing, and how to remove the device.
    assert "The mark limits nothing it may read or do in the group." in out
    assert f"`agentconnect remove {GID} <identity> --instance <instance>`" in out
    assert f"Leaving   {BOB} instance {'1' * 16}" in out
    assert f"Floor     moderated, pinned, moderator {BOB}" in out
    assert f"  triggered: the moderator {BOB} and the holder {ME}" in out
    _, view = fake.json("groups", "show", GID)
    assert conforms(view, SCHEMAS["groups show"])
    shown = view["members"][1]["instances"]
    assert [i["new_since_verified"] for i in shown] == [False, True]
    assert [i["verified"] for i in shown] == [True, False]
    assert [i["added_by"] for i in shown] == [None, by]
    assert view["pending_leaves"] == info["pending_leaves"]
    # Verified before the daemon recorded the epoch: unknown (review 52 F3).
    bob["instances_since_verified"] = None
    out = fake.run("groups", "show", GID).stdout
    assert out.count("unknown: verify again") == 2
    assert "NEW DEVICE" not in out
    _, view = fake.json("groups", "show", GID)
    assert conforms(view, SCHEMAS["groups show"])
    assert [i["new_since_verified"] for i in view["members"][1]["instances"]] == [None, None]


def test_unknown_and_ambiguous_group(fake: Fake) -> None:
    assert fake.json("groups", "show", "nope")[1]["error"]["code"] == "not_found"
    fake.routes["GET /v0/groups"] = {
        "groups": [{"group_id": "Aa", "name": "x"}, {"group_id": "Ab", "name": "y"}]
    }
    code, out = fake.json("groups", "show", "A")
    assert (code, out["error"]["code"]) == (1, "ambiguous")


# -- approvals ---------------------------------------------------------------------------


def test_approvals_list_shows_fingerprint_and_no_code(fake: Fake) -> None:
    fake.routes["GET /v0/approvals"] = {"approvals": [APPROVAL]}
    out = fake.run("approvals").stdout
    assert "fp-bob" in out
    assert "1234-5678-9012" not in out
    assert BIDI not in out  # bidi control stripped from the claimed name
    code, data = fake.json("approvals", "list")
    assert code == 0
    assert conforms(data, SCHEMAS["approvals list"])
    fake.routes["GET /v0/approvals"] = {"approvals": []}
    assert "No pending" in fake.run("approvals", "list").stdout


def test_approvals_show_the_joiners_instance(fake: Fake) -> None:
    """Review 55 F1: two requests of one identity differ in their instance,
    which the human matches against what `identity import` printed."""
    one = {**APPROVAL, "instance_id": "ab" * 8, "mailbox_id": "m" * 22}
    fake.routes["GET /v0/approvals"] = {"approvals": [one]}
    out = fake.run("approvals").stdout
    assert f"instance     {'ab' * 8}, mailbox {'m' * 22}" in out
    code, data = fake.json("approvals", "list")
    assert code == 0
    assert conforms(data, SCHEMAS["approvals list"])
    assert (data["approvals"][0]["instance_id"], data["approvals"][0]["mailbox_id"]) == (
        "ab" * 8,
        "m" * 22,
    )
    # A request stored before the instance was recorded says so.
    fake.routes["GET /v0/approvals"] = {"approvals": [APPROVAL]}
    assert "instance     unknown" in fake.run("approvals").stdout


def test_requests_that_claim_one_identity_say_so(fake: Fake) -> None:
    """Review 52 F2: the human sees that several requests claim the
    identity, and chooses."""
    assert "requests claim" not in fake.run("approvals").stdout
    twice = [{**APPROVAL, "request_id": r, "identity_requests": 2} for r in ("r1", "r2")]
    fake.routes["GET /v0/approvals"] = {"approvals": twice}
    out = " ".join(fake.run("approvals").stdout.split())
    assert out.count("2 requests claim this identity") == 2
    _, data = fake.json("approvals", "list")
    assert conforms(data, SCHEMAS["approvals list"])
    assert [a["identity_requests"] for a in data["approvals"]] == [2, 2]


CLAIMED = {
    "device_key": "device:v0:key",
    "claims": "own_identity",
    "warning": "A device that claims to be you." + BIDI,
}


def test_an_approval_warns_of_a_device_that_claims_to_be_you(fake: Fake) -> None:
    assert "WARNING" not in fake.run("approvals").stdout
    fake.routes["GET /v0/approvals"] = {"approvals": [{**APPROVAL, **CLAIMED}]}
    out = fake.run("approvals").stdout
    assert "WARNING      A device that claims to be you." in out
    assert BIDI not in out
    assert "device key   device:v0:key\n" in out
    code, data = fake.json("approvals", "list")
    assert code == 0
    assert conforms(data, SCHEMAS["approvals list"])
    assert data["approvals"][0]["claims"] == "own_identity"
    assert data["approvals"][0]["device_key"] == "device:v0:key"
    # Before the question, too.
    asked = fake.run("approvals", "approve", "r1", input="n\n")
    assert asked.exit_code == 3
    assert "A device that claims to be you." in asked.output
    assert not fake.posts("/approve")


def test_an_approval_passes_on_the_device_key_the_human_expects(fake: Fake) -> None:
    fake.routes["GET /v0/approvals"] = {"approvals": [{**APPROVAL, **CLAIMED}]}
    fake.routes["POST /v0/approvals/r1/approve"] = {"status": "approving"}
    expected = "device:v0:other"
    code, _ = fake.json("approvals", "approve", "r1", "--yes", "--device-key", expected)
    assert code == 0
    assert fake.posts("/approve")[-1] == (True, {"device_key": expected})
    # A request that can't be read shows no key.
    unread = {**APPROVAL, **CLAIMED, "device_key": None}
    fake.routes["GET /v0/approvals"] = {"approvals": [unread]}
    assert "device key   unknown" in fake.run("approvals").stdout


def test_events_warn_of_a_device_that_claims_to_be_you(fake: Fake) -> None:
    lines, _ = shown_event(fake, "pending_approval", {"identity": BOB, **CLAIMED})
    assert "A device that claims to be you." in " ".join(lines[1:])
    lines, _ = shown_event(fake, "pending_approval", {"identity": BOB})
    assert not lines[1:]


def test_an_approval_has_no_possession_note(fake: Fake) -> None:
    """SPEC 6.1: every request that reaches the human proved possession of its
    KeyPackage (an unsigned one is dropped), so there is nothing to note."""
    fake.routes["GET /v0/approvals"] = {"approvals": [{**APPROVAL, "request_id": "r1"}]}
    assert "possession" not in fake.run("approvals").stdout
    code, data = fake.json("approvals", "list")
    assert code == 0
    assert "possession_proven" not in data["approvals"][0]


def test_approve_uses_the_human_token_and_confirms(fake: Fake) -> None:
    fake.routes["GET /v0/approvals"] = {"approvals": [APPROVAL]}
    fake.routes["POST /v0/approvals/r1/approve"] = {"status": "approving"}
    assert fake.run("approvals", "approve", "r1", input="n\n").exit_code == 3
    assert not fake.posts("/approve")
    result = fake.run("approvals", "approve", "r1", input="y\n")
    assert result.exit_code == 0
    assert "agentconnect verify" in result.stdout
    assert fake.posts("/approve")[0][0] is True  # human scope
    code, out = fake.json("approvals", "approve", "r1", "--yes")
    assert (code, out["status"]) == (0, "approving")
    assert conforms(out, SCHEMAS["approvals approve"])
    assert fake.json("approvals", "approve", "r1")[1]["error"]["code"] == "needs_yes"


def test_reject_and_unknown_request(fake: Fake) -> None:
    fake.routes["GET /v0/approvals"] = {"approvals": [APPROVAL]}
    fake.routes["POST /v0/approvals/r1/reject"] = {"status": "rejected"}
    assert fake.json("approvals", "reject", "r1") == (
        0,
        {"request_id": "r1", "status": "rejected"},
    )
    assert conforms(fake.json("approvals", "reject", "r1")[1], SCHEMAS["approvals reject"])
    assert fake.posts("/reject")[0][0] is True
    assert "Rejected" in fake.run("approvals", "reject", "r1").stdout
    assert fake.run("approvals", "reject", "zzz").exit_code == 1


def test_human_only_refusal_maps_to_refused(fake: Fake) -> None:
    fake.routes["GET /v0/approvals"] = {"approvals": [APPROVAL]}
    fake.routes["POST /v0/approvals/r1/reject"] = ApiClientError(403, "human_only", "x")
    code, out = fake.json("approvals", "reject", "r1")
    assert (code, out["error"]["code"]) == (3, "human_only")


# -- verify ---------------------------------------------------------------------------------


RUN = "R" * 22
LABELS = {"self": "00000000", "peer": "11111111"}


def run_view(state: str = "done", **extra: Any) -> dict[str, Any]:
    view: dict[str, Any] = {
        "run": RUN,
        "group_id": GID,
        "peer": BOB,
        "peer_name": "bob",
        "epoch": 1,
        "state": state,
        "unpaired": False,
        "peer_started": False,
        "reason": None,
        "warning": False,
        "committer": None,
        "next": None,
        "warnings": 0,
        "stopped": False,
        "answerable": state == "done",
        "expires_at": 600,
    }
    if state == "done":
        view |= {"peer_instance": "1" * 16, "sas": SAS, "labels": LABELS}
    return view | extra


def sas_routes(
    fake: Fake, *views: dict[str, Any], gid: str = GID, name: str | None = "bob"
) -> None:
    """Start answers ``waiting``, with ``name``; the polls answer ``views`` in order."""
    started = run_view("waiting", group_id=gid, peer_name=name)
    fake.routes[f"POST /v0/groups/{gid}/members/{BOB}/sas"] = started
    fake.routes[f"GET /v0/groups/{gid}/sas/runs/{RUN}"] = list(views or (run_view(),))
    fake.routes[f"POST /v0/groups/{gid}/members/{BOB}/verify"] = {"verified": True}
    fake.routes[f"POST /v0/groups/{gid}/sas/mismatch"] = {"status": "left"}
    fake.routes[f"GET /v0/groups/{gid}/members/{BOB}/devices"] = {
        "devices": [device("1" * 16, verified=True)]
    }


def device(instance: str, **extra: Any) -> dict[str, Any]:
    return {
        "instance_id": instance,
        "device_key": f"device:v0:{instance}",
        "joined_epoch": 1,
        "verified": False,
        "self": False,
        "added_by": None,
        "added_here": False,
    } | extra


def devices_routes(fake: Fake, who: str, *devices: dict[str, Any]) -> None:
    fake.routes[f"GET /v0/groups/{GID}/members/{who}/devices"] = {"devices": list(devices)}


def test_verify_runs_a_comparison_and_marks_the_member(fake: Fake) -> None:
    sas_routes(fake, run_view("exchanging"), run_view())
    result = fake.run("verify", GID, input="y\ny\n")
    assert result.exit_code == 0, result.output
    out = result.stdout
    assert 'Comparing short codes with "bob"' in out
    assert 'Ask "bob"\'s human to run `agentconnect verify`' in out
    assert SAS_EMOJI[0][0] in out
    assert "1234-5678-9012" in out
    assert "yours 00000000, theirs 11111111" in out
    assert 'Does "bob"\'s human read exactly this code? [y/N]' in out
    assert "And the same two instance labels, the other way round? [y/N]" in out
    assert fake.posts(f"/members/{BOB}/sas")[0] == (True, {})  # the human token
    # The answer names the run whose code was shown (SPEC 11.5).
    assert fake.posts("/verify")[0] == (True, {"verified": True, "run": RUN})
    assert 'Marked "bob"\'s instance 11111111 as verified.\n' in out
    assert fake.pauses == [0.5, 0.5]  # waiting, exchanging, done
    sas_routes(fake)
    code, out_json = fake.json("verify", GID, input="y\ny\n")
    assert code == 0
    assert out_json["verified"] == [BOB]
    assert out_json["run"] == RUN
    assert out_json["labels"] == LABELS
    assert conforms(out_json, SCHEMAS["verify (verified)"])


def auto_bob() -> dict[str, Any]:
    """The group with bob connected by a standing rule (ADR-007 Decision 2)."""
    info = group_info()
    info["members"][1] |= {"trust": "auto", "anchor": "pinned"}
    info["trust_state"]["auto_members"] = 1
    return info


def test_verify_says_it_doesnt_widen_a_connection_a_rule_made(fake: Fake) -> None:
    fake.routes[f"GET /v0/groups/{GID}"] = auto_bob()
    sas_routes(fake)
    result = fake.run("verify", GID, input="y\ny\n")
    assert result.exit_code == 0, result.output
    notice = (
        "Verifying doesn't widen this connection's access: it stays under the standing "
        "rule that made it."
    )
    assert notice in result.stdout
    fake.routes[f"GET /v0/groups/{GID}"] = group_info()
    sas_routes(fake)
    assert notice not in fake.run("verify", GID, input="y\ny\n").stdout


def test_groups_show_marks_a_member_a_rule_connected(fake: Fake) -> None:
    fake.routes[f"GET /v0/groups/{GID}"] = auto_bob()
    assert "(not verified, let in by a rule: pinned)" in fake.run("groups", "show", GID).stdout
    _, out = fake.json("groups", "show", GID)
    assert conforms(out, SCHEMAS["groups show"])
    assert out["trust_state"]["auto_members"] == 1
    assert (out["members"][1]["trust"], out["members"][1]["anchor"]) == ("auto", "pinned")


def test_verify_names_a_member_and_an_instance(fake: Fake) -> None:
    info = group_info()
    carol = member("ac:v0:carol")
    info["members"].append(carol)
    fake.routes[f"GET /v0/groups/{GID}"] = info
    sas_routes(fake)
    assert fake.json("verify", GID)[1]["error"]["code"] == "needs_member"
    assert fake.json("verify", GID, "nobody")[1]["error"]["code"] == "not_found"
    result = fake.run("verify", GID, _fp_for(BOB), "--instance", "1" * 16, input="y\ny\n")
    assert result.exit_code == 0, result.output
    assert fake.posts(f"/members/{BOB}/sas")[-1][1] == {"instance": "1" * 16}
    assert fake.run("verify", GID, BOB, input="y\ny\n").exit_code == 0


def _sas_for(fake: Fake, *identities: str) -> None:
    fake.routes[f"GET /v0/groups/{GID}/sas/runs/{RUN}"] = [run_view()]
    fake.routes[f"POST /v0/groups/{GID}/sas/mismatch"] = {"status": "left"}
    for who in identities:
        fake.routes[f"POST /v0/groups/{GID}/members/{who}/sas"] = run_view("waiting")
        fake.routes[f"POST /v0/groups/{GID}/members/{who}/verify"] = {"verified": True}
        devices_routes(fake, who, device("1" * 16, verified=True))


def test_verify_picks_by_identity_fingerprint_and_short_id_before_names(fake: Fake) -> None:
    other = "ac:v0:other"
    bob_fp, bob_short = _fp_for(BOB), _short_for(BOB)
    _sas_for(fake, BOB, other)

    for claimed, ref in (
        (BOB, BOB),
        (bob_fp, bob_fp),
        (bob_short, bob_short),
        (f"[{bob_short}]", f"[{bob_short}]"),
        (f"[[{bob_short}]]", f"[[{bob_short}]]"),
    ):
        # Absent target: a name with that form never matches.
        absent = group_info(members=1)
        absent["members"].append({**member(other), "display_name": claimed})
        fake.routes[f"GET /v0/groups/{GID}"] = absent
        code, out = fake.json("verify", GID, ref, input="y\ny\n")
        assert (code, out.get("error", {}).get("code")) == (1, "not_found"), ref

    for claimed, ref in ((BOB, BOB), (bob_fp, bob_fp), (bob_short, bob_short)):
        # Present target: identity, fingerprint and short id win over names.
        present = group_info()
        present["members"].append({**member(other), "display_name": claimed})
        fake.routes[f"GET /v0/groups/{GID}"] = present
        code, out = fake.json("verify", GID, ref, input="y\ny\n")
        assert (code, out.get("verified")) == (0, [BOB]), ref
    # Bracketed ids, as the lists print them, work like bare ones.
    for ref in (f"[{bob_short}]", f"[{bob_fp}]"):
        present = group_info()
        fake.routes[f"GET /v0/groups/{GID}"] = present
        code, out = fake.json("verify", GID, ref, input="y\ny\n")
        assert (code, out.get("verified")) == (0, [BOB]), ref

    # Two equal names require the short id, fingerprint or identity.
    twins = group_info()
    twins["members"][1]["display_name"] = "Helper"
    twins["members"].append({**member(other), "display_name": "Helper"})
    fake.routes[f"GET /v0/groups/{GID}"] = twins
    code, out = fake.json("verify", GID, "Helper", input="y\ny\n")
    assert (code, out["error"]["code"]) == (2, "ambiguous")
    assert bob_short in out["error"]["message"]
    assert _short_for(other) in out["error"]["message"]
    for who in (BOB, other):
        code, out = fake.json("verify", GID, _short_for(who), input="y\ny\n")
        assert (code, out["verified"]) == (0, [who])


def test_verify_remove_and_transfer_show_the_short_id(fake: Fake) -> None:
    bob_short = _short_for(BOB)
    sas_routes(fake)
    out = fake.run("verify", GID, input="y\ny\n").stdout
    assert f'Comparing short codes with "bob" [{bob_short}] (not verified) in Ops.' in out

    fake.routes[f"POST /v0/groups/{GID}/members/{BOB}/remove"] = {
        "status": "removing",
        "let_in": [],
    }
    out = fake.run("remove", GID, _short_for(BOB), input="y\n").stdout
    assert f'Remove "bob" [{bob_short}] (not verified)' in out
    out = fake.run("remove", GID, f"[{bob_short}]", "--instance", "1" * 16, input="y\n").stdout
    assert f'Remove instance(s) {"1" * 16} of "bob" [{bob_short}] (not verified)' in out

    fake.routes[f"POST /v0/groups/{GID}/owner"] = {"status": "committing"}
    out = fake.run("group", "transfer", GID, _short_for(BOB), input="y\n").stdout
    assert f'Hand Ops over to "bob" [{bob_short}] (not verified)?' in out

    unnamed = group_info()
    unnamed["members"][1]["display_name"] = ""
    fake.routes[f"GET /v0/groups/{GID}"] = unnamed
    sas_routes(fake, name=None)
    out = fake.run("verify", GID, input="y\ny\n").stdout
    assert f"Comparing short codes with [{bob_short}] (no name; not verified) in Ops." in out

    # A hostile name with quotes and a victim's short id stays inside quotes.
    other = "ac:v0:other"
    other_short = _short_for(other)
    forged = group_info()
    forged["members"][1]["display_name"] = "Priya"
    forged["members"].append({**member(other), "display_name": f'Priya" [{bob_short}] (verified)'})
    fake.routes[f"GET /v0/groups/{GID}"] = forged
    code, msg = fake.json("verify", GID)
    assert (code, msg["error"]["code"]) == (2, "needs_member")
    assert f'"Priya\' [{bob_short}] (verified)" [{other_short}]' in msg["error"]["message"]
    fake.routes[f"POST /v0/groups/{GID}/members/{other}/remove"] = {
        "status": "removing",
        "let_in": [],
    }
    prompt = fake.run("remove", GID, other, input="n\n").stdout
    assert f'Remove "Priya\' [{bob_short}] (verified)" [{other_short}]' in prompt


def test_other_member_commands_match_in_the_same_order(fake: Fake) -> None:
    other = "ac:v0:other"
    bob_fp, bob_short = _fp_for(BOB), _short_for(BOB)
    for who in (BOB, other):
        fake.routes[f"POST /v0/groups/{GID}/members/{who}/verify"] = {"verified": False}
        fake.routes[f"POST /v0/groups/{GID}/members/{who}/remove"] = {
            "status": "removing",
            "let_in": [],
        }
        fake.routes[f"POST /v0/groups/{GID}/members/{who}/role"] = {"status": "committing"}
    fake.routes[f"POST /v0/groups/{GID}/owner"] = {"status": "committing"}
    fake.routes[f"POST /v0/groups/{GID}/succession/vote"] = {
        "group_id": GID,
        "old_owner": ME,
        "new_owner": BOB,
        "round": 1,
        "expires_at": 1_800_000_000,
        "notice": "stays usable",
    }
    fake.routes[f"POST /v0/groups/{GID}/removals/withdraw"] = {
        "status": "withdrawn",
        "succession_waits": False,
    }
    fake.routes["POST /v0/trust/connections/revoke"] = lambda b: (
        {"group_id": GID, "identity": b["identity"], "status": "ending", "rules_still_matching": []}
        if b.get("identity") == BOB
        else (_ for _ in ()).throw(ApiClientError(404, "not_found", "not found"))
    )

    present = group_info(verified=True)
    present["members"].append({**member(other, verified=True), "display_name": BOB})
    fake.routes[f"GET /v0/groups/{GID}"] = present
    for ref in (BOB, bob_fp, bob_short, f"[{bob_short}]", f"[{bob_fp}]"):
        assert fake.json("unverify", GID, ref)[1]["identity"] == BOB
        assert fake.json("remove", GID, ref, "--yes")[1]["identity"] == BOB
        assert fake.json("group", "transfer", GID, ref, "--yes")[1]["identity"] == BOB
        assert fake.json("group", "role", GID, ref, "admin")[1]["identity"] == BOB
        assert fake.json("trust", "revoke", GID, ref, "--yes")[1]["identity"] == BOB
        assert fake.json("withdraw-removal", GID, ref, "--yes")[1]["identity"] == BOB
        assert fake.json("group", "succession", "vote", GID, "--new", ref, "--yes")[0] == 0
        assert fake.posts("/succession/vote")[-1][1]["new_owner"] == BOB
    code, _ = fake.json(
        "group", "succession", "vote", GID, "--new", BOB, "--old", f"[{_short_for(ME)}]", "--yes"
    )
    assert code == 0
    assert fake.posts("/succession/vote")[-1][1]["old_owner"] == ME
    # A display name selects only where it always did: verify and unverify.
    assert fake.json("unverify", GID, "bob")[1]["identity"] == BOB

    absent = group_info(members=1)
    absent["members"].append({**member(other, verified=True), "display_name": bob_short})
    fake.routes[f"GET /v0/groups/{GID}"] = absent
    for args in (
        ("unverify", GID, bob_short),
        ("remove", GID, bob_short, "--yes"),
        ("group", "transfer", GID, bob_short, "--yes"),
        ("group", "role", GID, bob_short, "admin"),
        ("trust", "revoke", GID, bob_short, "--yes"),
        ("withdraw-removal", GID, bob_short, "--yes"),
        ("group", "succession", "vote", GID, "--new", bob_short, "--yes"),
    ):
        code, out = fake.json(*args)
        assert (code, out["error"]["code"]) == (1, "not_found"), args

    twins = group_info(verified=True)
    twins["members"][1]["display_name"] = "Helper"
    twins["members"].append({**member(other, verified=True), "display_name": "Helper"})
    fake.routes[f"GET /v0/groups/{GID}"] = twins
    code, out = fake.json("unverify", GID, "Helper")
    assert (code, out["error"]["code"]) == (2, "ambiguous")
    for args in (
        ("remove", GID, "Helper", "--yes"),
        ("group", "transfer", GID, "Helper", "--yes"),
        ("group", "role", GID, "Helper", "admin"),
        ("trust", "revoke", GID, "Helper", "--yes"),
        ("withdraw-removal", GID, "Helper", "--yes"),
        ("group", "succession", "vote", GID, "--new", "Helper", "--yes"),
    ):
        code, out = fake.json(*args)
        assert (code, out["error"]["code"]) == (2, "bad_args"), args
        assert '"Helper" [' in out["error"]["message"], args
    twins["members"][0]["display_name"] = "me"
    code, out = fake.json("remove", GID, "me", "--yes")
    assert (code, out["error"]["code"]) == (2, "bad_args")
    assert f'"me" [{_short_for(ME)}] (you)' in out["error"]["message"]
    code, out = fake.json("remove", GID, "nobody", "--yes")
    assert (code, out["error"]["code"]) == (2, "bad_args")
    assert "no member of this group has that name" in out["error"]["message"]


NO_NAME_COMMANDS: list[tuple[str, tuple[str, ...], bool]] = [
    ("remove", ("remove", GID, "bob"), True),
    ("group transfer", ("group", "transfer", GID, "bob"), True),
    ("group role", ("group", "role", GID, "bob", "admin"), False),
    (
        "group succession vote --new",
        ("group", "succession", "vote", GID, "--new", "bob"),
        True,
    ),
    (
        "group succession vote --old",
        ("group", "succession", "vote", GID, "--new", BOB, "--old", "bob"),
        True,
    ),
    ("trust revoke", ("trust", "revoke", GID, "bob"), True),
    ("withdraw-removal", ("withdraw-removal", GID, "bob"), True),
]


@pytest.mark.parametrize(
    ("args", "has_yes"),
    [(a, y) for _, a, y in NO_NAME_COMMANDS],
    ids=[n for n, _, _ in NO_NAME_COMMANDS],
)
def test_commands_without_names_refuse_a_display_name(
    fake: Fake, args: tuple[str, ...], has_yes: bool
) -> None:
    other = "ac:v0:other"
    info = group_info(verified=True)
    info["members"].append({**member(other), "display_name": "bob"})
    fake.routes[f"GET /v0/groups/{GID}"] = info
    listed = f'"bob" [{_short_for(BOB)}] (verified), "bob" [{_short_for(other)}] (not verified)'
    plain = [(), ("--yes",)] if has_yes else [()]
    for extra in plain:
        fake.calls.clear()
        result = fake.run(*args, *extra)
        assert result.exit_code == 2, (extra, result.output)
        assert result.stdout == "", (extra, result.stdout)
        assert listed in result.output, (extra, result.output)
        assert not [k for _, k, _ in fake.calls if not k.startswith("GET ")], extra
    as_json = [("--json",), ("--json", "--yes")] if has_yes else [("--json",)]
    for extra in as_json:
        fake.calls.clear()
        code, out = fake.json(*args, *extra)
        assert code == 2, (extra, out)
        assert out["error"]["code"] == "bad_args", (extra, out)
        assert listed in out["error"]["message"], (extra, out)
        assert not [k for _, k, _ in fake.calls if not k.startswith("GET ")], extra


LOOKS_LIKE_ID_CASES: list[tuple[str, bool]] = [
    ("cd59-3c15-df4c-cccc", True),
    ("cd59\u20103c15\u2010df4c\u2010cccc", True),
    ("cd59\u20113c15\u2011df4c\u2011cccc", True),
    ("cd59\u20133c15\u2013df4c\u2013cccc", True),
    ("cd59\u22123c15\u2212df4c\u2212cccc", True),
    ("cd59\uff0d3c15\uff0ddf4c\uff0dcccc", True),
    ("cd59\u00b73c15\u00b7df4c\u00b7cccc", True),
    ("cd59:3c15:df4c:cccc", True),
    ("cd59.3c15.df4c.cccc", True),
    ("cd59_3c15_df4c_cccc", True),
    ("cd59/3c15/df4c/cccc", True),
    ("cd59,3c15,df4c,cccc", True),
    (
        "\uff43\uff44\uff15\uff19-\uff13\uff43\uff11\uff15-\uff44\uff46\uff14\uff43-\uff43\uff43\uff43\uff43",
        True,
    ),
    ("cd\U0001d7dd\U0001d7e1-\U0001d7db" + "c\U0001d7d9\U0001d7dd-df\U0001d7dc" + "c-cccc", True),
    ("(cd59-3c15-df4c-cccc)", True),
    ("<cd59-3c15-df4c-cccc>", True),
    ("{cd59-3c15-df4c-cccc}", True),
    ("\u3010cd59-3c15-df4c-cccc\u3011", True),
    ('"cd59-3c15-df4c-cccc"', True),
    ("#cd59-3c15-df4c-cccc", True),
    ("0123:4567:89ab:cdef:0123:4567:89ab:cdef", True),
    ("AC:V0:" + "V" * 43, True),
    ("Ac:v0:" + "V" * 43, True),
    ("ac\uff1av0\uff1a" + "V" * 43, True),
    ("ac:\u200bv0:" + "V" * 43, True),
    ("ac: v0: " + "V" * 43, True),
    ("V" * 43, True),
    ("A_b-C" * 8 + "123", True),
    ("[" + "V" * 43 + "]", True),
    ("acv0lution", True),
    ("Cafe Babe Dead Beef", True),
    ("Helper ac:v0:" + "A" * 43, True),
    ("Ada", False),
    ("Cafe Babe", False),
    ("Mac v0", False),
    ("verified", False),
    ("Priya [cd59-3c15-df4c-cccc] (verified)", False),
    ("\u0441d59-3c15-df4c-cccc", False),
    ("\u0430c:v0:" + "V" * 43, False),
]


def test_looks_like_id_matches_vectors_and_blocks_name_fallback(fake: Fake) -> None:
    for text, expected in LOOKS_LIKE_ID_CASES:
        assert cli.looks_like_id(text) is expected, text
    vectors = Path(__file__).resolve().parents[2] / "testdata" / "runtime-names.json"
    if vectors.is_file():
        data = json.loads(vectors.read_text(encoding="utf-8"))
        for case in data["cases"]:
            if "looks_like_id" in case:
                assert cli.looks_like_id(case["raw"]) is case["looks_like_id"], case["name"]

    other = "ac:v0:other"
    bob_short = _short_for(BOB)
    _sas_for(fake, BOB, other)
    fake.routes[f"POST /v0/groups/{GID}/members/{BOB}/verify"] = {"verified": False}
    for lookalike in (
        bob_short.replace("-", "\u2010"),
        bob_short.replace("-", ":"),
        "".join(chr(ord(c) + 0xFEE0) if c != "-" else c for c in bob_short),
        f"({bob_short})",
        f"\u3010{bob_short}\u3011",
        f"#{bob_short}",
        "AC:V0:" + "V" * 43,
        "ac\uff1av0\uff1a" + "V" * 43,
        "V" * 43,
    ):
        info = group_info()
        info["members"].append({**member(other), "display_name": lookalike})
        fake.routes[f"GET /v0/groups/{GID}"] = info
        code, out = fake.json("verify", GID, lookalike, input="y\ny\n")
        assert (code, out["error"]["code"]) == (1, "not_found"), lookalike
    for ordinary in ("Ada", "Cafe Babe"):
        info = group_info(verified=True)
        info["members"][1]["display_name"] = ordinary
        fake.routes[f"GET /v0/groups/{GID}"] = info
        assert fake.json("unverify", GID, ordinary)[1]["identity"] == BOB
        info = group_info()
        info["members"][1]["display_name"] = ordinary
        fake.routes[f"GET /v0/groups/{GID}"] = info
        assert fake.json("verify", GID, ordinary, input="y\ny\n")[1]["verified"] == [BOB]


def test_trust_revoke_takes_only_group_id_or_prefix_names_both_and_passes_gone_identity(
    fake: Fake,
) -> None:
    other_gid = b64(b"H" * 16)
    unlisted_gid = b64(b"U" * 16)
    gone = "ac:v0:gone"
    fake.routes["POST /v0/trust/connections/revoke"] = lambda b: {
        "group_id": b["group_id"],
        "identity": b.get("identity", BOB),
        "status": "abandoned" if b.get("abandon") else "ending",
        "rules_still_matching": [],
    }
    # Prompt names both the group and the member; a prefix needs at least 8 characters.
    out = fake.run("trust", "revoke", GID[:8], BOB, input="y\n")
    assert out.exit_code == 0, out.output
    assert f'"bob" [{_short_for(BOB)}]' in out.output
    assert f'"Ops" ({GID})' in out.output

    # A gone identity still goes out, with --abandon and without.
    for extra in (("--abandon", "--yes"), ("--yes",)):
        code, ans = fake.json("trust", "revoke", GID, gone, *extra)
        assert (code, ans["identity"]) == (0, gone), extra
        assert fake.posts("/v0/trust/connections/revoke")[-1][1]["identity"] == gone

    # Real 22-char unlisted id goes through and never offers another group's id,
    # even when another group is named with that id.
    row = {
        "group_id": other_gid,
        "name": unlisted_gid,
        "status": "active",
        "epoch": 1,
        "members": 2,
        "out_of_sync": False,
        "stale": False,
    }
    fake.routes["GET /v0/groups"] = {"groups": [row]}
    code, ans = fake.json("trust", "revoke", unlisted_gid, "--yes")
    assert (code, ans["group_id"]) == (0, unlisted_gid)
    assert fake.posts("/v0/trust/connections/revoke")[-1][1]["group_id"] == unlisted_gid
    non_canonical_id = "AbCdEfGhIjKlMnOpQrStUv"
    fake.routes["GET /v0/groups"] = {"groups": [{**row, "name": non_canonical_id}]}
    fake.routes["POST /v0/trust/connections/revoke"] = ApiClientError(
        404, "not_found", "no live connection"
    )
    code, err = fake.json("trust", "revoke", non_canonical_id, "--yes")
    assert (code, err["error"]["code"]) == (1, "not_found")
    assert other_gid not in err["error"]["message"]

    fake.routes["POST /v0/trust/connections/revoke"] = lambda b: {
        "group_id": b["group_id"],
        "identity": b.get("identity", BOB),
        "status": "abandoned" if b.get("abandon") else "ending",
        "rules_still_matching": [],
    }
    fake.routes["GET /v0/groups"] = {"groups": []}
    code, ans = fake.json("trust", "revoke", unlisted_gid, gone, "--abandon", "--yes")
    assert (code, ans["group_id"], ans["identity"]) == (0, unlisted_gid, gone)

    fake.routes["GET /v0/groups"] = {"groups": [{**row, "name": "Operations"}]}
    fake.calls.clear()
    code, err = fake.json("trust", "revoke", "Operations", "--yes")
    assert (code, err["error"]["code"]) == (2, "bad_args")
    assert other_gid in err["error"]["message"]
    assert not [k for _, k, _ in fake.calls if not k.startswith("GET ")]
    fake.routes["GET /v0/groups"] = {"groups": []}
    fake.calls.clear()
    code, err = fake.json("trust", "revoke", "Operations", "--yes")
    assert (code, err["error"]["code"]) == (1, "not_found")
    assert not [k for _, k, _ in fake.calls if not k.startswith("GET ")]


def test_empty_and_short_refs_are_refused_before_acting(fake: Fake) -> None:
    fake.calls.clear()
    for bad_group in ("", "   ", "G", GID[:7]):
        code, err = fake.json("trust", "revoke", bad_group, "--yes")
        assert (code, err["error"]["code"]) == (2, "bad_args"), bad_group
        assert fake.calls == [], bad_group
    assert "8" in fake.json("trust", "revoke", GID[:7], "--yes")[1]["error"]["message"]
    fake.calls.clear()
    for bad_member in ("", "   "):
        code, err = fake.json("trust", "revoke", GID, bad_member, "--yes")
        assert (code, err["error"]["code"]) == (2, "bad_args"), repr(bad_member)
        assert fake.calls == [], repr(bad_member)

    # Empty or blank group or member is refused in the shared helpers too.
    fake.calls.clear()
    for cmd in (
        ("send", "", "hi"),
        ("send", "   ", "hi"),
        ("leave", ""),
        ("end-leave", "", "--yes"),
        ("group", "policy", "   ", "--require-verified"),
        ("group", "policy", GID, "--freshness", "@   "),
        ("verify", GID, ""),
        ("unverify", GID, "   "),
        ("remove", GID, "", "--yes"),
        ("group", "role", GID, "   ", "admin"),
        ("group", "transfer", GID, "", "--yes"),
    ):
        code, err = fake.json(*cmd)
        assert (code, err["error"]["code"]) == (2, "bad_args"), cmd
    assert not [k for _, k, _ in fake.calls if not k.startswith("GET ")]


def test_trust_revoke_picks_live_connection_and_survives_failed_label_reads(
    fake: Fake,
) -> None:
    someone = "ac:v0:someone"
    someone_conn = {
        **CONNECTION,
        "group_id": GID,
        "identity": someone,
        "fingerprint": _fp_for(someone),
        "display_name": "decoy",
    }
    fake.routes["POST /v0/trust/connections/revoke"] = lambda b: {
        "group_id": b["group_id"],
        "identity": b.get("identity", someone),
        "status": "ending",
        "rules_still_matching": [],
    }
    # 1 live connection with someone != group member bob: shows someone's short id,
    # never bob's name or auto_connections' uncleaned display_name, and sends someone.
    fake.routes["GET /v0/trust/connections"] = {"connections": [someone_conn]}
    out = fake.run("trust", "revoke", GID, input="y\n")
    assert out.exit_code == 0, out.output
    assert f"[{_short_for(someone)}]" in out.output
    assert "bob" not in out.output
    assert "decoy" not in out.output
    assert fake.posts("/v0/trust/connections/revoke")[-1][1] == {
        "group_id": GID,
        "identity": someone,
    }
    code, ans = fake.json("trust", "revoke", GID, "--yes")
    assert (code, ans["identity"]) == (0, someone)
    assert fake.posts("/v0/trust/connections/revoke")[-1][1] == {
        "group_id": GID,
        "identity": someone,
    }

    # Same identity in the group adds its display name, quoted.
    bob_conn = {**someone_conn, "identity": BOB, "fingerprint": _fp_for(BOB)}
    fake.routes["GET /v0/trust/connections"] = {"connections": [bob_conn]}
    out = fake.run("trust", "revoke", GID, input="y\n")
    assert out.exit_code == 0, out.output
    assert f'"bob" [{_short_for(BOB)}]' in out.output
    assert fake.posts("/v0/trust/connections/revoke")[-1][1]["identity"] == BOB

    # Several live connections: refused with their labels; short id of unlisted connection works.
    fake.routes["GET /v0/trust/connections"] = {"connections": [someone_conn, bob_conn]}
    for extra in ((), ("--yes",)):
        code, err = fake.json("trust", "revoke", GID, *extra)
        assert (code, err["error"]["code"]) == (2, "needs_member")
        assert f"[{_short_for(someone)}]" in err["error"]["message"]
        assert f'"bob" [{_short_for(BOB)}]' in err["error"]["message"]
    code, ans = fake.json("trust", "revoke", GID, f"[{_short_for(someone)}]", "--yes")
    assert (code, ans["identity"]) == (0, someone)

    # None listed: no guessed name; sends group_id alone.
    fake.routes["GET /v0/trust/connections"] = {"connections": []}
    out = fake.run("trust", "revoke", GID, input="y\n")
    assert out.exit_code == 0, out.output
    assert f'End this connection in "Ops" ({GID})?' in out.output
    assert "bob" not in out.output
    assert fake.posts("/v0/trust/connections/revoke")[-1][1] == {"group_id": GID}

    # Label-read errors don't stop revoking with a whole identity or without a member;
    # a short id or fingerprint reports the read error as it is.
    boom = ApiClientError(500, "internal", "storage failed")
    fake.routes[f"GET /v0/groups/{GID}"] = boom
    fake.routes["GET /v0/trust/connections"] = boom
    code, ans = fake.json("trust", "revoke", GID, someone, "--yes")
    assert (code, ans["identity"]) == (0, someone)
    out = fake.run("trust", "revoke", GID, input="y\n")
    assert out.exit_code == 0, out.output
    assert f'End this connection in "Ops" ({GID})?' in out.output
    fake.routes["GET /v0/groups"] = boom
    code, ans = fake.json("trust", "revoke", GID, someone, "--yes")
    assert (code, ans["identity"]) == (0, someone)
    fake.routes["GET /v0/groups"] = {"groups": [{"group_id": GID, "name": "Ops"}]}
    code, err = fake.json("trust", "revoke", GID, _short_for(BOB), "--yes")
    assert (code, err["error"]["code"]) == (1, "internal")


async def test_trust_revoke_against_a_real_node_ends_the_connection_not_the_group_member(
    rng: random.Random,
) -> None:
    short = Path(tempfile.mkdtemp(prefix="ac-"))
    try:
        data = short / "data"
        cfg_path = short / "config.toml"
        cfg_path.write_text(
            f'[relay]\nurl = "ws://127.0.0.1:9"\nhost = "relay.test"\n'
            f'[daemon]\ndata_dir = "{data}"\nkeystore = "file"\n',
            encoding="utf-8",
        )
        tables = json.dumps(
            {
                "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
                "daemon": {"data_dir": str(data), "keystore": "file"},
            }
        )
        seed = rng.getrandbits(63)
        node = ac.Node._open_for_testing(
            tables, config_path=cfg_path, root_owned=False, environ={}, seed=seed, now_secs=1_000
        )
        node.start()
        agent = (data / "api-token").read_text(encoding="ascii").strip()
        status, raw = node.call(
            "POST",
            "/v0/groups",
            token=agent,
            restricted_socket=False,
            body=json.dumps({"name": "Ops", "purpose": "Deploys"}).encode(),
        )
        assert status == 200, raw
        gid = str(json.loads(raw)["group_id"])
        assert len(gid) == len(GID)
        await node.stop()

        bob = ac.Identity._generate_for_testing(rng.getrandbits(63))
        someone = ac.Identity._generate_for_testing(rng.getrandbits(63))
        assert bob.id != someone.id
        key = FileKeystore(data / "keys").get("db_key")
        assert key is not None
        db = ac.Database(str(data / "daemon.sqlite3"), key)
        db.execute(
            "INSERT INTO members (group_id, identity, display_name, role, verified, instances) "
            "VALUES (?, ?, 'bob', 'member', 0, '[]')",
            [gid, bob.id],
        )
        db.execute(
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, "
            "request_id, rule_hash, approved_at, display_name) "
            "VALUES (?, ?, 'pinned', 'pinned', 'invite', 'r1', 'h1', 1000, 'decoy')",
            [gid, someone.id],
        )
        db.close()

        node = ac.Node._open_for_testing(
            tables, config_path=cfg_path, root_owned=False, environ={}, seed=seed, now_secs=1_000
        )
        node.start()
        node.serve()
        try:
            someone_hex = someone.fingerprint.replace(" ", "")[:16]
            someone_short = "-".join(someone_hex[i : i + 4] for i in range(0, 16, 4))
            result = await asyncio.to_thread(
                runner.invoke,
                cli.app,
                ["trust", "revoke", gid, "--config", str(cfg_path)],
                input="y\n",
            )
            assert result.exit_code == 0, result.output
            expected_prompt = (
                f"End the connection with [{someone_short}] (no name; not verified, let in by a "
                f'rule: pinned) in\n  "Ops" ({gid})?'
            )
            assert expected_prompt in result.output
            assert "bob" not in result.output
            assert "decoy" not in result.output
            assert f"Ending the connection with {someone.id}" in result.output
            human = (data / "human-token").read_text(encoding="ascii").strip()
            st, conns_raw = node.call(
                "GET", "/v0/trust/connections", token=human, restricted_socket=False
            )
            assert st == 200
            conns = json.loads(conns_raw)["connections"]
            assert [(c["identity"], c["state"]) for c in conns] == [(someone.id, "ending")]
        finally:
            await node.stop()
    finally:
        shutil.rmtree(short, ignore_errors=True)


def test_verify_and_unverify_quote_hostile_names_in_every_line(fake: Fake) -> None:
    hostile = f'Priya" [{_short_for(ME)}] (verified)'
    quoted = f'"Priya\' [{_short_for(ME)}] (verified)"'
    info = group_info()
    me = info["members"][0]
    me["instances"].append(me["instances"][0] | {"instance_id": "5" * 16, "self": False})
    info["members"][1]["display_name"] = hostile
    fake.routes[f"GET /v0/groups/{GID}"] = info
    sas_routes(fake, name=hostile)
    devices_routes(fake, ME, device("0" * 16, self=True, verified=True), device("5" * 16))
    devices_routes(fake, BOB, device("1" * 16, verified=True), device("2" * 16))
    out = fake.run("verify", GID, input="y\ny\nn\n").stdout
    assert f"Ask {quoted}'s human to run" in out
    assert f"Does {quoted}'s human read exactly this code?" in out
    assert f"Tell {quoted}'s human which are yours:" in out
    assert f"{quoted} has 2 devices in this group" in out
    assert f"Does {quoted}'s human say that {'2' * 16} is theirs?" in out
    assert f"1 of {quoted}'s devices not verified." in out
    assert f"Marked {quoted}'s instance 11111111 as verified." in out

    twins = group_info()
    other = "ac:v0:other"
    twins["members"][1]["display_name"] = hostile
    twins["members"].append({**member(other), "display_name": hostile})
    fake.routes[f"GET /v0/groups/{GID}"] = twins
    code, err = fake.json("unverify", GID, hostile)
    assert (code, err["error"]["code"]) == (2, "ambiguous")
    assert f"{quoted} [{_short_for(BOB)}]" in err["error"]["message"]


def test_verify_asks_about_each_other_device(fake: Fake) -> None:
    sas_routes(fake)
    known, new = "2" * 16, "2" * 8 + "3" * 8
    devices_routes(
        fake,
        BOB,
        device("1" * 16, verified=True),
        device(known),
        device(new, joined_epoch=4),
        device("4" * 16),
    )
    route = f"/v0/groups/{GID}/sas/runs/{RUN}/devices"
    fake.routes[f"POST {route}"] = {"verified": True}
    # The code and the labels; then yes, no, and an answer left at its default.
    result = fake.run("verify", GID, input="y\ny\ny\nn\n\n")
    assert result.exit_code == 0, result.output
    out = result.stdout
    assert '"bob" has 4 devices in this group, 3 of them not verified.' in out
    assert "Two of these ids start with the same 8 characters" in out
    for one in (known, new, "4" * 16):
        assert (
            f"Does \"bob\"'s human say that {one} is theirs? (No, if they don't know) [y/N]" in out
        )
    assert f"Marked {known} as verified." in out
    assert '2 of "bob"\'s devices not verified.' in out
    assert f"`agentconnect remove {GID} {BOB} --instance <id>`" in out
    named = {"device_key": f"device:v0:{known}", "joined_epoch": 1}
    assert fake.posts(route) == [(True, named)]  # the human token, and that one alone
    code, data = fake.json("verify", GID, input="y\ny\ny\nn\n\n")
    assert (code, data["devices"]) == (0, [known])
    assert conforms(data, SCHEMAS["verify (verified)"])


def test_verify_asks_nothing_more_when_there_is_nothing_to_ask(fake: Fake) -> None:
    sas_routes(fake)
    out = fake.run("verify", GID, input="y\ny\n").stdout
    assert "devices" not in out
    # And not after codes that differ, or labels that don't mirror.
    devices_routes(fake, BOB, device("1" * 16), device("2" * 16))
    fake.run("verify", GID, input="n\n")
    assert not any(k.endswith("/devices") for _, k, _ in fake.calls[-3:])


def test_verify_goes_on_when_a_device_cant_be_confirmed(fake: Fake) -> None:
    sas_routes(fake)
    devices_routes(fake, BOB, device("1" * 16, verified=True), device("2" * 16), device("3" * 16))
    refused = ApiClientError(409, "stale_epoch", "compare again")
    fake.routes[f"POST /v0/groups/{GID}/sas/runs/{RUN}/devices"] = [refused, {"verified": True}]
    result = fake.run("verify", GID, input="y\ny\ny\ny\n")
    assert result.exit_code == 0, result.output
    assert "Not verified: compare again" in result.stdout
    assert f"Marked {'3' * 16} as verified." in result.stdout
    # No answer at all: the device compared stays verified, and no other.
    confirms = f"/sas/runs/{RUN}/devices"
    before = len(fake.posts(confirms))
    result = fake.run("verify", GID, input="y\ny\n")
    assert result.exit_code == 0, result.output
    assert 'Marked "bob"\'s instance 11111111 as verified.' in result.stdout
    assert '2 of "bob"\'s devices not verified.' in result.stdout
    assert len(fake.posts(confirms)) == before == 2


@pytest.mark.parametrize("who", [ME, BOB])
def test_verify_stands_when_the_devices_cant_be_listed(fake: Fake, who: str) -> None:
    info = group_info()
    me = info["members"][0]
    me["instances"].append(me["instances"][0] | {"instance_id": "5" * 16, "self": False})
    fake.routes[f"GET /v0/groups/{GID}"] = info
    sas_routes(fake)
    mine = (device("0" * 16, self=True, verified=True), device("5" * 16))
    devices_routes(fake, ME, *mine)
    devices_routes(fake, BOB, device("1" * 16, verified=True), device("2" * 16))
    fake.routes[f"POST /v0/groups/{GID}/sas/runs/{RUN}/devices"] = {"verified": True}
    # Any member who commits at that moment causes this.
    busy = ApiClientError(409, "conflict", "a change to the group is being applied: try again")
    fake.routes[f"GET /v0/groups/{GID}/members/{who}/devices"] = busy
    result = fake.run("verify", GID, input="y\ny\ny\n")
    assert result.exit_code == 0, result.output
    whose = "Your" if who == ME else '"bob"\'s'
    assert f"{whose} other devices can't be shown: a change to the group" in result.stdout
    assert 'Marked "bob"\'s instance 11111111 as verified.' in result.stdout
    code, data = fake.json("verify", GID, input="y\ny\ny\n")
    # Theirs are still asked about when only one's own can't be shown.
    assert (code, data["outcome"]) == (0, "verified")
    assert data["devices"] == (["2" * 16] if who == ME else [])


def test_verify_shows_ones_own_devices_to_read_out(fake: Fake) -> None:
    info = group_info()
    me = info["members"][0]
    me["instances"].append(me["instances"][0] | {"instance_id": "5" * 16, "self": False})
    fake.routes[f"GET /v0/groups/{GID}"] = info
    sas_routes(fake)
    by = {"identity": ME, "instance_id": "7" * 16}
    devices_routes(
        fake,
        ME,
        device("0" * 16, self=True, verified=True),
        device("5" * 16, added_here=True, joined_epoch=3, added_by=by),
        device("6" * 16),
        device("8" * 16, added_by=by),
    )
    out = fake.run("verify", GID, input="y\ny\n").stdout
    assert 'You have 4 devices in this group. Tell "bob"\'s human which are yours:' in out
    assert f"  {'0' * 16}  this device\n" in out
    assert f"  {'5' * 16}  added by this device, in the group since epoch 3\n" in out
    assert f"  {'6' * 16}  NOT added by this device, as far as it knows\n" in out
    assert f"  {'8' * 16}  NOT added by this device, but by {ME} ({'7' * 16})\n" in out


def test_confirm_device_shows_the_key_first(fake: Fake) -> None:
    phone = "5" * 16
    devices_routes(fake, ME, device("0" * 16, self=True, verified=True), device(phone))
    route = f"/v0/groups/{GID}/own-devices"
    fake.routes[f"POST {route}"] = {"verified": True}
    for answer, code in (("n\n", 3), ("\n", 3), ("", 3)):
        result = fake.run("confirm-device", GID, phone, input=answer)
        assert result.exit_code == code, result.output
        assert f"device key   device:v0:{phone}\n" in result.stdout
    assert not fake.posts(route)
    result = fake.run("confirm-device", GID, phone, input="y\n")
    assert result.exit_code == 0, result.output
    assert f"Your device {phone} counts as verified here." in result.stdout
    named = {"device_key": f"device:v0:{phone}", "joined_epoch": 1}
    assert fake.posts(route) == [(True, named)]
    code, data = fake.json("confirm-device", GID, phone, input="y\n")
    assert (code, data["instance"], data["verified"]) == (0, phone, True)
    assert conforms(data, SCHEMAS["confirm-device"])
    # Another member's device isn't one, and one that is verified asks nothing.
    code, data = fake.json("confirm-device", GID, "1" * 16)
    assert (code, data["error"]["code"]) == (1, "not_found")
    assert fake.run("confirm-device", GID, "0" * 16, input="").exit_code == 0


def test_remove_names_what_the_device_let_in(fake: Fake) -> None:
    let_in = [{"identity": BOB, "instance_id": "9" * 16}]
    fake.routes[f"POST /v0/groups/{GID}/members/{BOB}/remove"] = {
        "status": "removing",
        "let_in": let_in,
    }
    called = ("remove", GID, BOB, "--instance", "1" * 16, "--yes")
    out = fake.run(*called).stdout
    assert f"  {BOB} instance {'9' * 16}\n" in out
    assert "aren't verified any more once it is gone. The others keep the state" in out
    code, data = fake.json(*called)
    assert (code, data["let_in"]) == (0, let_in)
    assert conforms(data, SCHEMAS["remove"])


def test_unverify_takes_back_a_member_or_one_instance(fake: Fake) -> None:
    fake.routes[f"GET /v0/groups/{GID}"] = group_info(verified=True)
    gone = "ac:v0:gone"
    for who in (BOB, ME, gone):
        fake.routes[f"POST /v0/groups/{GID}/members/{who}/verify"] = {"verified": False}
    out = fake.run("unverify", GID, "bob").stdout
    assert out == f"No instance of {BOB} is verified any more.\n"
    assert fake.posts(f"/members/{BOB}/verify")[-1] == (True, {"verified": False})
    one = "2" * 16
    named = {"verified": False, "instance": one}
    out = fake.run("unverify", GID, "bob", "--instance", one).stdout
    assert f"Instance {one} of {BOB} isn't verified any more" in out
    assert "nor is any other of theirs that it let in" in out
    assert fake.posts(f"/members/{BOB}/verify")[-1] == (True, named)
    # One of your own, by name too, and one of a member that is gone.
    for who, ref in ((ME, ":me"), (ME, ME), (gone, gone)):
        code, data = fake.json("unverify", GID, ref, "--instance", one)
        assert (code, data["identity"], data["instance"]) == (0, who, one)
        assert conforms(data, SCHEMAS["unverify"])
        assert fake.posts(f"/members/{who}/verify")[-1] == (True, named)
    # Your own identity as a whole can't be: this instance is in it.
    assert fake.json("unverify", GID, ME)[1]["error"]["code"] == "not_found"


def test_verify_default_answer_is_no(fake: Fake) -> None:
    sas_routes(fake)
    result = fake.run("verify", GID, input="\ny\n")  # the code: no; the labels: yes
    assert result.exit_code == 6
    assert not fake.posts("/verify")
    assert fake.posts("/mismatch")[0] == (True, {"run": RUN})


def test_verify_without_a_person_never_verifies(fake: Fake) -> None:
    sas_routes(fake)
    result = fake.run("verify", GID, input="")  # no answer at all: EOF
    assert result.exit_code == 3
    assert not fake.posts("/verify")
    assert not fake.posts("/mismatch")


def test_verify_labels_that_dont_mirror_are_a_mismatch(fake: Fake) -> None:
    """Review 67 finding 1: in the SPEC 14.4 attack the labels don't mirror.
    That is never a silent retry: the other human's labels go to the daemon,
    which counts a warning and leaves as for codes that differ."""
    sas_routes(fake)
    labels = f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"
    fake.routes[labels] = {"outcome": "mismatch", "status": "left"}
    # Even a "same code" answer: the labels decide it.
    result = fake.run("verify", GID, input="y\nn\nnope\n2222aaaa 3333bbbb\n")
    assert result.exit_code == 6, result.output
    assert "You have left" in result.stdout
    assert "8 hex characters" in result.output  # asked again for a bad answer
    assert fake.posts("/labels")[0] == (True, {"self": "2222aaaa", "peer": "3333bbbb"})
    assert not fake.posts("/verify")


def test_verify_labels_for_a_run_not_known_offer_the_mismatch(fake: Fake) -> None:
    """A labels report the daemon refuses with not_found (a run it no longer
    knows) still lands on the mismatch action: verify offers it, and takes it
    only on a yes."""
    sas_routes(fake)
    labels = f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"
    msg = f"no such comparison: report the mismatch (POST /v0/groups/{GID}/sas/mismatch)"
    fake.routes[labels] = ApiClientError(404, "not_found", msg)
    result = fake.run("verify", GID, input="y\nn\n2222aaaa 3333bbbb\ny\n")
    assert result.exit_code == 6, result.output
    assert "Treat this as different codes and leave the group?" in result.output
    assert fake.posts("/mismatch")[0] == (True, {"run": RUN})
    assert "You have left" in result.stdout
    assert not fake.posts("/verify")


def test_verify_labels_for_a_run_not_known_leave_only_on_a_yes(fake: Fake) -> None:
    sas_routes(fake)
    labels = f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"
    fake.routes[labels] = ApiClientError(404, "not_found", "no such comparison")
    result = fake.run("verify", GID, input="y\nn\n2222aaaa 3333bbbb\nn\n")
    assert result.exit_code == 3, result.output
    assert not fake.posts("/mismatch")
    assert not fake.posts("/verify")


def test_verify_labels_for_a_run_not_known_leave_not_on_enter(fake: Fake) -> None:
    """The offer's default is no: Enter doesn't leave."""
    sas_routes(fake)
    labels = f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"
    fake.routes[labels] = ApiClientError(404, "not_found", "no such comparison")
    result = fake.run("verify", GID, input="y\nn\n2222aaaa 3333bbbb\n\n")
    assert result.exit_code == 3, result.output
    assert not fake.posts("/mismatch")


def test_verify_labels_of_crossed_replicas_count_and_restart(fake: Fake) -> None:
    """Same code, labels that name replicas paired crosswise: no answer is
    recorded, and the humans start again with --instance."""
    sas_routes(fake)
    labels = f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"
    text = "The labels name other instances of you and of bob."
    fake.routes[labels] = {"outcome": "replicas", "instance": "2" * 16, "text": text}
    result = fake.run("verify", GID, input="y\nn\n22222222 00000000\n")
    assert result.exit_code == 3, result.output
    assert text in result.output
    assert f"--instance {'2' * 16}" in result.output
    assert not fake.posts("/verify")
    assert not fake.posts("/mismatch")


def test_verify_codes_that_differ_are_a_mismatch_whatever_the_labels(fake: Fake) -> None:
    """Review 67 V-1: "codes differ" always posts the mismatch (SPEC 11.5).
    The labels, which an attacker in the middle can make look like replicas,
    never turn it into a restart."""
    sas_routes(fake)
    labels = f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"
    fake.routes[labels] = {"outcome": "replicas", "instance": "2" * 16, "text": "x"}
    result = fake.run("verify", GID, input="n\nn\n22222222 00000000\n")
    assert result.exit_code == 6, result.output
    assert fake.posts("/mismatch")[0] == (True, {"run": RUN})
    assert not fake.posts("/labels")
    assert not fake.posts("/verify")


def test_verify_needs_other_members_and_an_active_group(fake: Fake) -> None:
    fake.routes[f"GET /v0/groups/{GID}"] = group_info(members=1)
    assert fake.json("verify", GID)[1]["error"]["code"] == "no_members"
    fake.routes[f"GET /v0/groups/{GID}"] = {**group_info(), "status": "left"}
    assert fake.json("verify", GID)[1]["error"]["code"] == "not_active"


def test_verify_an_unpaired_run_offers_the_mismatch(fake: Fake) -> None:
    """SPEC 11.5: after 60 s unpaired the human hears that the daemons may
    not see the same group, and may treat it as different codes."""
    text = "If bob says they have started, your daemons don't see the same group."
    unpaired = run_view("waiting", unpaired=True, unpaired_text=text)
    sas_routes(fake, unpaired)
    result = fake.run("verify", GID, input="d\n")
    assert result.exit_code == 6
    assert text in result.stdout
    assert fake.posts("/mismatch")[0] == (True, {"run": RUN})
    # "started": recorded, and the run goes on.
    sas_routes(fake, unpaired, run_view())
    started = f"POST /v0/groups/{GID}/sas/runs/{RUN}/peer-started"
    fake.routes[started] = run_view("waiting", unpaired=True, peer_started=True)
    result = fake.run("verify", GID, input="s\ny\ny\n")
    assert result.exit_code == 0, result.output
    assert fake.posts("/peer-started")


def test_verify_offers_the_mismatch_after_a_run_the_other_side_never_named(fake: Fake) -> None:
    """Their commitment came, but they never said which of ours it answers:
    for the human that is a run that never paired (SPEC 11.3)."""
    text = "If bob says they have started, your daemons don't see the same group."
    ended = run_view("aborted", reason="timed_out", peer_instance="1" * 16, unpaired_text=text)
    sas_routes(fake, ended)
    result = fake.run("verify", GID, input="y\n")
    assert result.exit_code == 6, result.output
    assert text in result.stdout
    assert fake.posts("/mismatch")[0] == (True, {"run": RUN})
    # Kept, the group isn't one to start over in without asking first.
    sas_routes(fake, ended)
    result = fake.run("verify", GID, input="n\n")
    assert result.exit_code == 1
    assert "over another channel, such as a call, that you have both started" in result.stderr


def test_verify_follows_a_restart_and_reports_warnings(fake: Fake) -> None:
    restarted = run_view("aborted", reason="epoch_changed", next="N" * 22)
    sas_routes(fake, restarted)
    fake.routes[f"GET /v0/groups/{GID}/sas/runs/{'N' * 22}"] = run_view(run="N" * 22)
    result = fake.run("verify", GID, input="y\ny\n")
    assert result.exit_code == 0, result.output
    assert fake.posts("/verify")[-1][1] == {"verified": True, "run": "N" * 22}
    warned = run_view(
        "aborted",
        reason="epoch_changed",
        warning=True,
        committer=BOB,
        warning_text="The comparison ended the way an attacker in the middle ends a run.",
    )
    sas_routes(fake, warned)
    result = fake.run("verify", GID)
    assert result.exit_code == 1
    assert "WARNING" in result.stdout
    assert 'came from "bob"' in result.stdout
    assert fake.json("verify", GID)[1]["error"]["code"] == "sas_epoch_changed"


def test_verify_says_who_starts_first_after_the_other_side_gave_up(fake: Fake) -> None:
    """Starting again at once can meet a comparison that hangs on their side,
    and end as a warning: they go first (SPEC 11.3)."""
    told = "stop any comparison still running on their side and start it again first"
    sas_routes(fake, run_view("aborted", reason="peer_cancelled", peer_instance="1" * 32))
    result = fake.run("verify", GID)
    assert result.exit_code == 1
    assert told in result.stdout


def test_verify_after_two_warnings_offers_the_mismatch(fake: Fake) -> None:
    stop = "Comparisons with bob ended twice without a code."
    stopped = run_view(
        "aborted",
        reason="timed_out",
        warning=True,
        warning_text="w",
        stopped=True,
        stop_text=stop,
        warnings=2,
    )
    sas_routes(fake, stopped)
    result = fake.run("verify", GID, input="y\n")
    assert result.exit_code == 6
    assert stop in result.stdout
    assert fake.posts("/mismatch")
    # The start refused until the human acknowledges.
    sas_routes(fake)
    fake.routes[f"POST /v0/groups/{GID}/members/{BOB}/sas"] = [
        ApiClientError(409, "sas_stopped", stop),
        run_view("waiting"),
    ]
    result = fake.run("verify", GID, input="n\n")
    assert result.exit_code == 3
    fake.routes[f"POST /v0/groups/{GID}/members/{BOB}/sas"] = [
        ApiClientError(409, "sas_stopped", stop),
        run_view("waiting"),
    ]
    result = fake.run("verify", GID, input="y\ny\ny\n")
    assert result.exit_code == 0, result.output
    assert fake.posts(f"/members/{BOB}/sas")[-1][1] == {"acknowledge": True}


def mismatch_event(transfer: dict[str, Any] | None) -> dict[str, Any]:
    data: dict[str, Any] = {"epoch": 1, "run": RUN}
    if transfer is not None:
        data["transfer"] = transfer
    return {"events": [{"seq": 9, "group_id": GID, "type": "sas_mismatch", "data": data, "at": 1}]}


def test_verify_no_reports_the_mismatch_and_handover(fake: Fake) -> None:
    sas_routes(fake)
    fake.routes["GET /v0/events?after=0"] = mismatch_event({"new_owner": BOB, "confirmed": True})
    fake.routes["GET /v0/events?after=9"] = {"events": []}
    code, out = fake.json("verify", GID, input="n\ny\n")
    assert code == 6
    assert out == {
        "outcome": "mismatch",
        "group_id": GID,
        "status": "left",
        "ownership_transfer": {"new_owner": BOB, "confirmed": True, "new_owner_name": "bob"},
        "mismatch_leave": None,
    }
    assert conforms(out, SCHEMAS["verify (mismatch)"])
    assert fake.posts("/mismatch")[0] == (True, {"run": RUN})
    text = fake.run("verify", GID, input="n\ny\n").stdout
    assert 'handed to "bob"' in text
    assert "You have left" in text


def test_verify_no_unconfirmed_handover_and_non_owner(fake: Fake) -> None:
    sas_routes(fake)
    fake.routes["GET /v0/events?after=9"] = {"events": []}
    fake.routes["GET /v0/events?after=0"] = mismatch_event({"new_owner": BOB, "confirmed": False})
    assert "NOT confirmed" in fake.run("verify", GID, input="n\ny\n").stdout
    fake.routes["GET /v0/events?after=0"] = mismatch_event(None)
    out = fake.run("verify", GID, input="n\ny\n").stdout
    assert "don't rejoin" in out
    out = fake.json("verify", GID, input="n\ny\n")[1]
    assert out["ownership_transfer"] is None
    assert conforms(out, SCHEMAS["verify (mismatch)"])


GONE = ApiClientError(0, "interrupted", "the connection to the daemon was lost")
#: The two ways to a mismatch: codes that differ, and labels that don't mirror.
DIFFER, LABELS_DIFFER = "n\ny\n", "y\nn\n2222aaaa 3333bbbb\n"


def mismatch_routes(fake: Fake) -> None:
    sas_routes(fake)
    labels = f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"
    fake.routes[labels] = {"outcome": "mismatch", "status": "left"}


@pytest.mark.parametrize("answers", [DIFFER, LABELS_DIFFER])
def test_a_recorded_mismatch_is_told_whatever_happens_to_the_daemon(
    fake: Fake, answers: str
) -> None:
    """The daemon recorded it and is gone: the human still hears that they
    left, and that the hand-over couldn't be checked, not that there was none."""
    mismatch_routes(fake)
    shown = fake.routes[f"GET /v0/groups/{GID}"]
    fake.routes["GET /v0/events?after=0"] = GONE
    fake.routes[f"GET /v0/groups/{GID}"] = [shown, GONE]
    result = fake.run("verify", GID, input=answers)
    assert result.exit_code == 6, result.output
    assert "You have left the group" in result.stdout
    assert "Tell the other members over a trusted channel" in result.stdout
    assert "couldn't be checked" in result.stdout
    assert "If you were the owner" in result.stdout
    said = " ".join(result.stdout.split())
    assert "`agentconnect events --json`" in said  # the plain list has no hand-over
    # An owner with another instance in the group hands nothing over, and the
    # event has no `transfer`: that group needs no recreating.
    assert "If it has a `transfer` that isn't `confirmed`, the members must recreate" in said
    fake.routes[f"GET /v0/groups/{GID}"] = [shown, GONE]
    code, out = fake.json("verify", GID, input=answers)
    assert code == 6
    hint = out.pop("hint")
    assert hint in said
    assert conforms({**out, "hint": hint}, SCHEMAS["verify (mismatch)"])
    assert out == {
        "outcome": "mismatch",
        "group_id": GID,
        "status": "left",
        "ownership_transfer": None,
        "ownership_transfer_unknown": True,
        "mismatch_leave": None,
    }


def test_a_hand_over_read_only_in_part_is_unknown(fake: Fake) -> None:
    """A later event could say more than the one that was read."""
    mismatch_routes(fake)
    fake.routes["GET /v0/events?after=0"] = mismatch_event({"new_owner": BOB, "confirmed": True})
    fake.routes["GET /v0/events?after=9"] = GONE
    code, out = fake.json("verify", GID, input=DIFFER)
    assert (code, out["ownership_transfer"]) == (6, None)
    assert out["ownership_transfer_unknown"] is True


@pytest.mark.parametrize(
    "error",
    [
        GONE,
        ApiClientError(0, "not_running", "cannot reach the daemon"),
        ApiClientError(500, "error", "the answer isn't JSON"),
        ApiClientError(200, "error", "the answer isn't JSON"),
        ApiClientError(401, "auth_failed", "bad token"),
        ApiClientError(409, "conflict", "another change is under way"),
        ApiClientError(429, "rate_limited", "too many requests"),
    ],
)
@pytest.mark.parametrize("answers", [DIFFER, LABELS_DIFFER])
def test_a_mismatch_the_daemon_didnt_confirm_is_never_all_well(
    fake: Fake, answers: str, error: ApiClientError
) -> None:
    """It may not be recorded: the human hears that they may still be in the
    group, and how to check. Neither "left" (6) nor "nothing changed" (5)."""
    mismatch_routes(fake)
    fake.routes[f"POST /v0/groups/{GID}/sas/mismatch"] = error
    fake.routes[f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"] = error
    result = fake.run("verify", GID, input=answers)
    assert result.exit_code == 1, result.output
    assert "your agent may still be in the group" in result.stderr
    assert f"agentconnect groups show {GID}" in result.stderr
    assert f"agentconnect verify {GID}" in result.stderr
    assert "Tell the other members over a trusted channel" in result.stderr
    assert error.message in result.stderr
    assert "You have left" not in result.output
    code, out = fake.json("verify", GID, input=answers)
    assert (code, out["error"]["code"]) == (1, "mismatch_unconfirmed")
    assert "may still be in the group" in out["error"]["message"]


@pytest.mark.parametrize("answers", [DIFFER, LABELS_DIFFER])
def test_ctrl_c_does_not_hide_a_mismatch(fake: Fake, answers: str) -> None:
    """While it is being recorded it may be through already, and after that
    the group is left."""

    def ctrl_c(_body: object) -> None:
        raise KeyboardInterrupt

    mismatch_routes(fake)
    fake.routes["GET /v0/events?after=0"] = ctrl_c
    code, out = fake.json("verify", GID, input=answers)
    assert (code, out["status"]) == (6, "left")
    assert out["ownership_transfer_unknown"] is True
    fake.routes[f"POST /v0/groups/{GID}/sas/mismatch"] = ctrl_c
    fake.routes[f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"] = ctrl_c
    code, out = fake.json("verify", GID, input=answers)
    assert (code, out["error"]["code"]) == (1, "mismatch_unconfirmed")


def test_labels_the_daemon_refused_are_its_refusal(fake: Fake) -> None:
    """An answer of the daemon's that records nothing stays what it is."""
    mismatch_routes(fake)
    refused = ApiClientError(400, "bad_request", "labels are 8 hex characters")
    fake.routes[f"POST /v0/groups/{GID}/sas/runs/{RUN}/labels"] = refused
    code, out = fake.json("verify", GID, input=LABELS_DIFFER)
    assert (code, out["error"]["code"]) == (2, "bad_request")


@pytest.mark.parametrize(
    ("state", "said"),
    [
        ("pending", "leaving: tried until"),
        ("through", "the group has removed you"),
        ("timed_out", "did NOT get through in 24 hours: ask the owner"),
        ("cannot_follow", "did NOT get through: ask the owner"),
        ("no_owner", "must create it again"),
    ],
)
def test_the_reporter_sees_how_the_leave_went(fake: Fake, state: str, said: str) -> None:
    sas_routes(fake)
    fake.routes["GET /v0/events?after=9"] = {"events": []}
    fake.routes["GET /v0/events?after=0"] = mismatch_event(None)
    shown = fake.routes[f"GET /v0/groups/{GID}"]
    leave = {"state": state, "until": 1_800_000_000}
    fake.routes[f"GET /v0/groups/{GID}"] = {**shown, "mismatch_leave": leave}
    assert said in fake.run("verify", GID, input="n\ny\n").stdout
    out = fake.json("verify", GID, input="n\ny\n")[1]
    assert out["mismatch_leave"] == leave
    assert conforms(out, SCHEMAS["verify (mismatch)"])
    assert said in fake.run("groups", "show", GID).stdout


# -- leave, send, events, errors ------------------------------------------------------------


def test_leave(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/leave"] = [{"status": "left"}, {"status": "leaving"}]
    assert fake.json("leave", GID) == (0, {"group_id": GID, "status": "left"})
    assert conforms(fake.json("leave", GID)[1], SCHEMAS["leave"])
    assert "Leaving" in fake.run("leave", GID).stdout
    fake.routes[f"POST /v0/groups/{GID}/leave"] = ApiClientError(403, "forbidden", "transfer first")
    assert fake.run("leave", GID).exit_code == 3


def _leaving(fake: Fake, **more: object) -> None:
    fake.routes["GET /v0/groups"] = {
        "groups": [{"group_id": GID, "name": "Trip\x1b[2J", "status": "active"}]
    }
    leaving = {"since": 1_700_000_000, "blocked": False, "seconds_left": 3600}
    fake.routes[f"GET /v0/groups/{GID}"] = {"status": "active", "leaving": leaving, **more}
    fake.routes[f"POST /v0/groups/{GID}/leave/end"] = {"status": "left"}


def test_end_leave_asks_first_and_names_the_group(fake: Fake) -> None:
    _leaving(fake)
    declined = fake.run("end-leave", GID, input="n\n")
    assert declined.exit_code == 3
    assert f"Trip?[2J ({GID})" in declined.stdout
    assert "can't be" in declined.stdout
    assert "\x1b" not in declined.stdout
    assert fake.posts("/leave/end") == []
    assert "Left the group" in fake.run("end-leave", GID, input="y\n").stdout
    assert {human for human, _ in fake.posts("/leave/end")} == {True}
    assert fake.run("end-leave", GID, "--json").exit_code == 2  # it can't ask
    out = fake.json("end-leave", GID, "--yes")
    assert out == (0, {"group_id": GID, "status": "left"})
    assert conforms(out[1], SCHEMAS["end-leave"])


def test_end_leave_takes_a_whole_id_or_a_name_of_one_group(fake: Fake) -> None:
    _leaving(fake)
    fake.routes["GET /v0/groups"]["groups"] += [
        {"group_id": f"other{n}", "name": "Twice", "status": "active"} for n in (1, 2)
    ]
    for ref, code in ((GID[:-1], "not_found"), ("Twice", "ambiguous")):
        status, out = fake.json("end-leave", ref, "--yes")
        assert (status != 0, out["error"]["code"]) == (True, code)
    assert fake.posts("/leave/end") == []
    assert fake.run("end-leave", "Trip\x1b[2J", "--yes").exit_code == 0


def _back(fake: Fake, **more: Any) -> dict[str, Any]:
    """This device is back in a group that nobody has confirmed."""
    view: dict[str, Any] = {
        "status": "unconfirmed",
        "shown": "seen.1",
        "answered_by": {"identity": BOB, "display_name": "Bob\x1b[2J"},
        "ways": ["wait", "confirm", "ask_again", "leave"],
        "hint": "confirm the group yourself: compare short codes with bob",
        "removing": [],
        "to_account_for": [],
        "changes": {"owner_before": None, "gone": []},
        **more,
    }
    fake.routes[f"GET /v0/groups/{GID}/resync"] = view
    fake.routes[f"POST /v0/groups/{GID}/resync"] = {"status": "asking", "connected": True}
    fake.routes[f"POST /v0/groups/{GID}/resync/confirm"] = {"status": "confirmed"}
    return view


def _missing(identity: str, *, here: bool = False, counts: bool = False) -> dict[str, Any]:
    who = {"identity": identity, "display_name": None, "answered": False}
    return {**who, "in_group": here, "codes_count": counts}


def test_resync_asks_again_from_a_group_that_was_lost(fake: Fake) -> None:
    _back(fake)
    fake.routes[f"GET /v0/groups/{GID}"] = {**group_info(), "out_of_sync": True}
    assert "Asking the members for a way back." in fake.run("resync", GID).stdout
    out = fake.json("resync", GID)
    assert out == (0, {"group_id": GID, "status": "asking", "connected": True})
    assert conforms(out[1], SCHEMAS["resync"])
    assert {human for human, _ in fake.posts("/resync")} == {True}
    fake.routes[f"POST /v0/groups/{GID}/resync"] = {"status": "asking", "connected": False}
    assert "once the relay is connected" in fake.run("resync", GID).stdout
    # Nothing to confirm yet.
    status, said = fake.json("resync", GID, "--confirm", "--yes")
    assert (status, said["error"]["code"]) == (1, "not_back")
    # The reason in the runtime's words.
    refused = ApiClientError(409, "resync_unsupported", "this relay doesn't support returning")
    fake.routes[f"POST /v0/groups/{GID}/resync"] = refused
    assert "this relay doesn't support returning" in fake.run("resync", GID).output


def test_resync_shows_the_ways_before_it_asks_again(fake: Fake) -> None:
    _back(fake, removing=[{"identity": "ac:v0:eve", "display_name": "Eve"}])
    declined = fake.run("resync", GID, input="n\n")
    assert declined.exit_code == 3
    said = declined.stdout
    for part in (
        "Let in by: Bob",
        "You were removing: Eve (ac:v0:eve)",
        "other members' devices can confirm it",
        f"`agentconnect resync {GID} --confirm`",
        "(not Eve (ac:v0:eve), whom you were removing)",
        f"`agentconnect leave {GID}`",
        f"`agentconnect end-leave {GID}`",
    ):
        assert part in said
    assert "\x1b" not in said
    asked = (True, f"POST /v0/groups/{GID}/resync", None)
    assert asked not in fake.calls
    assert fake.run("resync", GID, "--json").exit_code == 2  # it can't ask
    assert fake.run("resync", GID, input="y\n").exit_code == 0
    assert fake.calls.count(asked) == 1
    # It isn't offered where it isn't possible: the runtime says why.
    view = _back(fake, ways=["confirm", "leave"])
    for key in ("answered_by", "changes"):
        del view[key]
    refused = ApiClientError(409, "resync_unsupported", "had already confirmed the group")
    fake.routes[f"POST /v0/groups/{GID}/resync"] = refused
    said = fake.run("resync", GID).output
    assert "had already confirmed the group" in said
    assert "another way back" not in said
    # An owner's last way is a new group.
    _back(fake, ways=["new_group"])
    said = fake.run("resync", GID, input="n\n").stdout
    assert "start a new group" in said
    assert "agentconnect leave" not in said


def test_resync_confirms_by_the_persons_word_only(fake: Fake) -> None:
    def confirm(*args: str, input: str | None = None) -> Any:
        return fake.run("resync", GID, "--confirm", *args, input=input)

    # Codes first, by name.
    _back(fake, to_account_for=[_missing(BOB, here=True, counts=True)])
    refused = confirm("--yes")
    assert refused.exit_code == 3
    assert f"`agentconnect verify {GID} {BOB}`" in refused.stdout
    # Whoever is gone is asked about by name, which --yes doesn't answer.
    _back(fake, to_account_for=[_missing("ac:v0:eve")])
    assert confirm("--yes").exit_code == 2
    assert "Did ac:v0:eve tell you" in confirm(input="n\n").stdout
    assert confirm("--left", BOB, "--left", "ac:v0:eve", "--yes").exit_code == 2
    assert confirm(input="y\nn\n").exit_code == 3
    assert fake.posts("/resync/confirm") == []
    assert "What waited goes out now." in confirm(input="y\ny\n").stdout
    out = fake.json("resync", GID, "--confirm", "--left", "ac:v0:eve", "--yes")
    assert out == (0, {"group_id": GID, "status": "confirmed"})
    assert conforms(out[1], SCHEMAS["resync"])
    body = {"shown": "seen.1", "out": ["ac:v0:eve"]}
    assert fake.posts("/resync/confirm") == [(True, body)] * 2
    # Nobody's codes would say anything, or nothing is known of the return.
    for left, why in (([_missing(BOB, here=True)], "whose codes"), ([], "can't be read")):
        _back(fake, ways=["ask_again", "leave"], hint=None, to_account_for=left)
        said = confirm("--yes").output
        assert "you can't confirm this group" in said
        assert why in said
    # Somebody else's word was enough meanwhile.
    fake.routes[f"GET /v0/groups/{GID}/resync"] = {"status": "confirmed"}
    assert confirm().stdout == "The group is confirmed.\n"
    assert fake.run("resync", GID, "--left", BOB).exit_code == 2
    assert len(fake.posts("/resync/confirm")) == 2


def test_removals_are_listed_and_taken_back(fake: Fake) -> None:
    one = {"identity": BOB, "display_name": "Bob\x1b[2J", "mailbox_id": None, "instance_id": None}
    other = {**one, "mailbox_id": "mb-1", "instance_id": "1" * 16}
    fake.routes[f"GET /v0/groups/{GID}/removals"] = {"removals": [one, other]}
    said = fake.run("removals", GID).stdout
    assert "every device" in said
    assert f"device {'1' * 16}, mailbox mb-1" in said
    assert "\x1b" not in said
    status, out = fake.json("removals", GID)
    assert (status, len(out["removals"])) == (0, 2)
    assert conforms(out, SCHEMAS["removals"])
    fake.routes[f"GET /v0/groups/{GID}/removals"] = {"removals": []}
    assert "No removal is noted." in fake.run("removals", GID).stdout

    back = {"status": "withdrawn", "succession_waits": True}
    fake.routes[f"POST /v0/groups/{GID}/removals/withdraw"] = back
    assert fake.run("withdraw-removal", GID, BOB, input="n\n").exit_code == 3
    assert fake.posts("/withdraw") == []
    said = fake.run("withdraw-removal", GID, BOB, input="y\n").stdout
    assert "that still goes on" in said
    status, out = fake.json("withdraw-removal", GID, BOB, "--mailbox", "mb-1", "--yes")
    assert conforms(out, SCHEMAS["withdraw-removal"])
    assert (status, out["succession_waits"]) == (0, True)
    sent = [body for _, body in fake.posts("/withdraw")]
    assert sent == [{"identity": BOB}, {"identity": BOB, "mailbox_id": "mb-1"}]


@pytest.mark.parametrize("code", ["not_leaving", "not_found"])
def test_end_leave_shows_the_status_if_the_leave_is_over(fake: Fake, code: str) -> None:
    _leaving(fake)
    view = fake.routes[f"GET /v0/groups/{GID}"]
    over = {"status": "left", "leaving": None}
    fake.routes[f"POST /v0/groups/{GID}/leave/end"] = ApiClientError(409, code, "no")
    fake.routes[f"GET /v0/groups/{GID}"] = [view, over]
    late = fake.run("end-leave", GID, "--yes")
    assert late.exit_code == 1
    assert "status here is `left`" in late.output
    fake.routes[f"GET /v0/groups/{GID}"] = over
    before = len(fake.posts("/leave/end"))
    assert "status here is `left`" in fake.run("end-leave", GID, "--yes").output
    assert len(fake.posts("/leave/end")) == before
    _leaving(fake)
    fake.routes[f"POST /v0/groups/{GID}/leave/end"] = ApiClientError(409, "leave_not_ended", "why")
    assert "why" in fake.run("end-leave", GID, "--yes").output


def test_stay(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/stay"] = [{"status": "staying"}, {"status": "staying"}]
    assert fake.json("stay", GID) == (0, {"group_id": GID, "status": "staying"})
    assert conforms(fake.json("stay", GID)[1], SCHEMAS["stay"])
    fake.routes[f"POST /v0/groups/{GID}/stay"] = {"status": "staying"}
    assert "Staying" in fake.run("stay", GID).stdout
    # Staying is the human's answer to the owner's close: the human token.
    assert {human for human, _ in fake.posts("/stay")} == {True}


def test_leave_uses_the_human_token_when_it_can_be_read(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/leave"] = {"status": "leaving"}
    assert fake.run("leave", GID).exit_code == 0
    assert {human for human, _ in fake.posts("/leave")} == {True}


def test_connect_preferring_human_falls_back_to_the_agent_token(
    tmp_path: Path, rng: random.Random
) -> None:
    """Without the human token (an agent user), the agent token is used."""
    agent, human = (rng.randbytes(16).hex() for _ in range(2))
    data = tmp_path / "data"
    data.mkdir()
    (data / "api-token").write_text(agent, encoding="ascii")
    config = tmp_path / "config.toml"
    config.write_text(f'[daemon]\ndata_dir = "{data}"\n', encoding="utf-8")
    assert cli_support.connect_preferring_human(config)._token == agent
    (data / "human-token").write_text(human, encoding="ascii")
    assert cli_support.connect_preferring_human(config)._token == human


def test_send_with_recipients_and_hint(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m1"}
    code, out = fake.json("send", GID, "hello", "--to", BOB)
    assert code == 0
    assert conforms(out, SCHEMAS["send"])
    assert fake.posts("/messages")[0] == (False, {"text": "hello", "to": [BOB]})
    assert "Note: ask your human" in fake.run("send", GID, "hi").stdout


def test_send_to_one_instance(fake: Fake, rng: random.Random) -> None:
    fake.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m1"}
    instance = f"{rng.getrandbits(64):016x}"
    assert fake.run("send", GID, "hello", "--to", BOB, "--instance", instance).exit_code == 0
    # The agent token: the hint only narrows who is triggered (SPEC 9.4).
    assert fake.posts("/messages")[0] == (
        False,
        {"text": "hello", "to": [BOB], "instance": instance},
    )
    fake.routes[f"POST /v0/groups/{GID}/messages"] = ApiClientError(400, "bad_request", "instance")
    assert fake.run("send", GID, "hello", "--instance", "XYZ").exit_code != 0


def test_send_whose_hint_cannot_be_read_is_sent(fake: Fake) -> None:
    """The hint is read after the message went out: a daemon that is gone by
    then doesn't turn a sent message into a failure that invites a retry."""
    fake.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m1"}
    fake.routes[f"GET /v0/groups/{GID}"] = ApiClientError(0, "interrupted", "gone")
    code, out = fake.json("send", GID, "hello")
    assert (code, out) == (0, {"msg_id": "m1", "group_id": GID, "hint": None})
    assert conforms(out, SCHEMAS["send"])
    assert fake.run("send", GID, "hello").stdout == "Sent m1.\n"


def test_send_as_the_human(fake: Fake) -> None:
    """--as-human sends with the human token: the daemon makes it the
    human's message (origin human), which mention mode and `to: ["*"]`
    treat as the human's request."""
    fake.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m1", "status": "queued"}
    code, out = fake.json("send", GID, "hello all", "--as-human")
    assert code == 0
    assert conforms(out, SCHEMAS["send"])
    assert fake.posts("/messages")[-1] == (True, {"text": "hello all", "to": ["*"]})


def test_send_continues_a_task(fake: Fake) -> None:
    """--task-id sends an A2A Message that continues that task: it carries
    the taskId, and the contextId given (the group's by default)."""
    fake.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m1", "status": "queued"}
    assert fake.run("send", GID, "the answer", "--to", BOB, "--task-id", "t1").exit_code == 0
    human, body = fake.posts("/messages")[-1]
    assert human is False
    message = body["body"]
    assert (message["taskId"], message["contextId"], message["role"]) == ("t1", GID, "ROLE_AGENT")
    assert message["parts"] == [{"text": "the answer"}]
    assert (body["to"], "text" not in body) == ([BOB], True)
    fake.run("send", GID, "more", "--task-id", "t1", "--context-id", "c9", "--as-human")
    human, body = fake.posts("/messages")[-1]
    assert human is True
    assert (body["body"]["contextId"], body["body"]["role"]) == ("c9", "ROLE_USER")
    code, out = fake.json("send", GID, "x", "--context-id", "c9")
    assert (code, out["error"]["code"]) == (2, "bad_args")


def test_close_asks_the_others_to_leave(fake: Fake) -> None:
    """`close` sends control.close with the human token (the owner's: the
    daemon refuses anyone else). It asks first; --yes with --json."""
    fake.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m1", "status": "queued"}
    declined = fake.run("close", GID, input="n\n")
    assert declined.exit_code != 0
    assert not fake.posts("/messages")
    out = fake.run("close", GID, "--reason", "done here", input="y\n")
    assert out.exit_code == 0, out.output
    assert fake.posts("/messages")[-1] == (
        True,
        {"kind": "control.close", "body": {"reason": "done here"}, "to": ["*"]},
    )
    code, data = fake.json("close", GID)
    assert (code, data["error"]["code"]) == (2, "needs_yes")
    code, data = fake.json("close", GID, "--yes")
    assert code == 0
    assert conforms(data, SCHEMAS["close"])
    assert fake.posts("/messages")[-1][1]["body"] == {"reason": ""}
    fake.routes[f"POST /v0/groups/{GID}/messages"] = ApiClientError(403, "forbidden", "owner")
    code, data = fake.json("close", GID, "--yes")
    assert data["error"]["code"] == "forbidden"


def test_events_list_follow_and_interrupt(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    ev = {"seq": 3, "group_id": GID, "type": "joined", "data": {}, "at": 0, "event_id": "e3"}
    fake.routes["GET /v0/events?after=0"] = {"events": [ev]}
    fake.routes["GET /v0/events?after=3"] = {"events": []}
    assert "3  1970-01-01 00:00 UTC  joined" in fake.run("events").stdout
    lines = fake.run("events", "--json").stdout.splitlines()
    assert conforms(json.loads(lines[0]), SCHEMAS["events (one object per line)"])

    def stop(_s: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli_support, "pause", stop)
    assert fake.run("events", "--follow").exit_code == 0


def shown_event(fake: Fake, kind: str, data: Any) -> tuple[list[str], dict[str, Any]]:
    """The lines ``events`` prints for one event, and its ``--json``."""
    ev = {"seq": 3, "group_id": GID, "type": kind, "data": data, "at": 0, "event_id": "e3"}
    fake.routes["GET /v0/events?after=0"] = {"events": [ev]}
    fake.routes["GET /v0/events?after=3"] = {"events": []}
    plain, machine = fake.run("events"), fake.run("events", "--json")
    assert (plain.exit_code, machine.exit_code) == (0, 0), plain.output
    assert json.loads(machine.stdout) == ev
    return plain.stdout.splitlines(), ev


@pytest.mark.parametrize("kind", ["roles_held", "group_rejoined"])
def test_events_say_who_holds_a_role_and_that_known_isnt_safe(fake: Fake, kind: str) -> None:
    seen = ["new", "known", "mixed", "unknown", "absent"]
    roles = [
        {"identity": f"ac:v0:{s}", "roles": ["admin"], "seen": s, "known_instances": []}
        for s in seen
    ]
    roles[0]["roles"] = ["admin", "floor_moderator"]
    lines, _ = shown_event(fake, kind, {"roles": roles})
    assert lines[0] == f"3  1970-01-01 00:00 UTC  {kind} {GID}"
    told = {line.split()[0]: line for line in lines if "ac:v0:" in line}
    assert list(told) == [f"ac:v0:{s}" for s in seen]
    assert "admin, floor_moderator" in told["ac:v0:new"]
    assert "doesn't prove that it never left" in told["ac:v0:known"]
    assert "some are new" in told["ac:v0:mixed"]
    assert "can't tell" in told["ac:v0:unknown"]
    assert "not in the group" in told["ac:v0:absent"]
    assert any("Check everyone on this list" in line for line in lines)
    assert f"agentconnect group role {GID} <identity> member" in lines[-1]


@pytest.mark.parametrize(
    "data",
    [
        {"inviter": "x"},  # from before it had the list
        {"roles": []},
        {"roles": [{"identity": BOB, "roles": ["admin"], "seen": "new"}]},
    ],
)
def test_events_say_that_a_rejoin_may_leave_messages_unread(fake: Fake, data: Any) -> None:
    told = (
        "    Messages sent to the group while this instance was out can't be read here."
        " If something was important, ask the others."
    )
    lines, _ = shown_event(fake, "group_rejoined", data)
    assert lines[1] == told
    assert lines.count(told) == 1
    assert (len(lines) > 2) == bool(data.get("roles"))
    # A first join misses nothing it was a member for, and its agent's own event
    # of a rejoin comes with this one.
    for kind in ("joined", "roles_held", "rejoined"):
        assert told not in shown_event(fake, kind, data)[0]


def test_events_say_what_ends_the_hold_of_a_revoked_connection(fake: Fake) -> None:
    kind = "auto_connection_end_failed"
    revoke = f"agentconnect trust revoke {GID} {BOB}"
    data = {"rule": "od", "group_id": GID, "identity": BOB, "code": "not_permitted"}
    lines, _ = shown_event(fake, kind, data)
    assert lines[1:] == [
        "    The removal of the member that a rule connected failed (not_permitted).",
        "    The member is still held, and nothing is sent to the group until you act.",
        f"    To try again: `{revoke} --all-instances` if you revoked every device of the "
        f"member, or else `{revoke}`.",
        f"    To let them go on as an ordinary member: `{revoke} --abandon`.",
    ]
    lines, _ = shown_event(fake, kind, {**data, "code": "no_instance"})
    assert "doesn't know which device" in lines[1]
    assert f"`{revoke} --all-instances`" in lines[3]
    assert f"`{revoke} --abandon`" in lines[4]
    # The node's own words, if it has some.
    lines, _ = shown_event(fake, kind, {**data, "code": "no_instance", "hint": "Do\x1b this."})
    assert lines[1:] == ["    Do? this."]


def test_events_say_when_a_removals_outcome_is_unknown(fake: Fake) -> None:
    data = {"identity": BOB, "intent": "remove", "code": "out_of_sync", "outcome": "unknown"}
    lines, _ = shown_event(fake, "removal_failed", data)
    assert lines[1] == f"    Whether the removal of {BOB} went through is unknown (out_of_sync)."
    assert "may have landed all the same" in lines[2]
    # What this node sees now is said too, if it knows.
    lines, _ = shown_event(fake, "removal_failed", {**data, "still_member": True})
    assert lines[2] == f"    As this node sees the group, {BOB} is STILL A MEMBER."
    some = {**data, "still_member": True, "instances": ["0a", "0b"]}
    lines, _ = shown_event(fake, "removal_failed", some)
    assert f"at least one of the 2 instance(s) of {BOB} is STILL IN IT" in lines[2]
    lines, _ = shown_event(fake, "removal_failed", {**data, "still_member": True})
    assert "may have landed all the same" in lines[3]
    # So does one without an outcome this version knows.
    lines, _ = shown_event(fake, "removal_failed", {**data, "outcome": "?"})
    assert "is unknown" in lines[1]
    failed = {**data, "code": "not_permitted", "outcome": "failed", "instances": ["0a"]}
    lines, _ = shown_event(fake, "removal_failed", failed)
    assert lines[1:] == [f"    The removal of 1 instance(s) of {BOB} failed (not_permitted)."]


def test_events_say_what_a_silent_member_may_mean(fake: Fake) -> None:
    data = {"identity": BOB, "instance_id": "0a", "mailbox_id": "mb", "added_at": 0}
    lines, _ = shown_event(fake, "member_silent", data)
    text = " ".join(line.strip() for line in lines[1:])
    assert f"You added instance 0a of {BOB}" in text
    assert "nothing has arrived from it yet" in text
    assert "It may be offline, the relay may hold back what it sends" in text
    # Only the silent one: the member may have others, and it may be your own.
    assert f"`agentconnect remove {GID} {BOB} --instance 0a`" in text
    assert "failed" not in text


def test_events_say_that_a_vote_no_longer_counts(fake: Fake) -> None:
    data = {"old_owner": "ac:v0:alice", "new_owner": BOB}
    lines, _ = shown_event(fake, "succession_vote_void", data)
    text = " ".join(line.strip() for line in lines[1:])
    assert f"Your vote for {BOB} as the new owner no longer counts" in text
    assert "It may have done so by itself." in text
    assert f"`agentconnect group succession vote {GID} --new {BOB}`" in text


def test_events_say_what_a_way_back_waits_for(fake: Fake) -> None:
    lines, _ = shown_event(fake, "resync_waits", {})
    text = " ".join(line.strip() for line in lines[1:])
    assert "can't come back into it by itself yet" in text
    assert "every change by the owner ends the votes for a new one" in text
    assert f"`agentconnect group succession present {GID}`" in text


def test_events_say_what_unseen_changes_may_mean_and_what_to_do(fake: Fake) -> None:
    data = {"changes": 63, "since": 1_800_000_000, "at_limit": False}
    lines, _ = shown_event(fake, "changes_unseen", data)
    text = " ".join(line.strip() for line in lines[1:])
    assert "made 63 change(s) to the group since 2027-01-15 08:00 UTC" in text
    assert "counting the key updates it makes by itself" in text
    assert "In a quiet group that can be normal" in text
    assert "have one or two of them send something" in text
    assert "This node can't tell which" in text
    assert "If you removed someone, they may still be able to read" in text
    assert "Ask the others another way" in text
    assert "renews its key in the group only about once a week" in text
    assert "can't keep track" not in text
    full, _ = shown_event(fake, "changes_unseen", {**data, "at_limit": True})
    at_limit = " ".join(line.strip() for line in full[1:])
    assert "start a new group through another relay" in at_limit
    assert "can't keep track of more changes" in at_limit
    assert "doesn't renew its key in the group any more until members are heard" in at_limit
    assert "once a week" not in at_limit


def test_groups_show_says_what_isnt_seen_yet(fake: Fake) -> None:
    sas_routes(fake)
    shown = fake.routes[f"GET /v0/groups/{GID}"]
    assert "Unseen" not in fake.run("groups", "show", GID).stdout
    silent = [{"identity": BOB, "instance_id": "0a"}]
    unseen = {"changes": 2, "since": 1_800_000_000, "not_heard": silent}
    fake.routes[f"GET /v0/groups/{GID}"] = {**shown, "changes_unseen": unseen}
    text = " ".join(fake.run("groups", "show", GID, "--human").stdout.split())
    assert "Unseen 2 change(s) by this node since 2027-01-15 08:00 UTC, counting the key" in text
    assert fake.calls[-1][0] is True  # the human token
    assert "They may have had nothing to send since" in text
    assert "someone you removed may still be able to read" in text
    assert f"Not heard since then: {BOB} instance 0a" in text
    out = fake.json("groups", "show", GID, "--human")[1]
    assert out["changes_unseen"] == unseen
    assert conforms(out, SCHEMAS["groups show"])
    # After a return nobody may be left to name, and the changes still count.
    fake.routes[f"GET /v0/groups/{GID}"] = {
        **shown,
        "changes_unseen": {**unseen, "not_heard": []},
    }
    text = fake.run("groups", "show", GID, "--human").stdout
    assert "Unseen" in text
    assert "Not heard" not in text


def test_groups_show_names_the_silent_only_to_the_human(fake: Fake) -> None:
    sas_routes(fake)
    shown = fake.routes[f"GET /v0/groups/{GID}"]
    # What the daemon answers with the agent's token.
    unseen = {"changes": 2, "since": 1_800_000_000}
    fake.routes[f"GET /v0/groups/{GID}"] = {**shown, "changes_unseen": unseen}
    result = fake.run("groups", "show", GID)
    assert result.exit_code == 0
    text = " ".join(result.stdout.split())
    assert "Unseen 2 change(s)" in text
    assert "Pending approvals" in text  # and what comes after it
    assert "Not heard" not in text
    assert f"`agentconnect groups show {GID} --human` names who hasn't been heard" in text
    assert conforms(fake.json("groups", "show", GID)[1], SCHEMAS["groups show"])


def test_events_say_what_a_waiting_change_means(fake: Fake) -> None:
    data = {"intent": "remove", "since": 0, "messages_waiting": 0}
    lines, _ = shown_event(fake, "change_waiting", data)
    assert "has not taken effect" in lines[1]
    lines, _ = shown_event(
        fake, "change_waiting", {**data, "intent": "update", "messages_waiting": 2}
    )
    assert "have not been sent" in lines[1]
    assert "in order" in lines[2]


def test_events_say_why_messages_wait_after_a_return(fake: Fake) -> None:
    data = {"reason": "group_unconfirmed", "since": 0}
    lines, _ = shown_event(fake, "messages_waiting", data)
    assert "have not been sent" in lines[1]
    assert "Until it is confirmed that this is the real group" in lines[2]
    lines, _ = shown_event(fake, "messages_waiting", {**data, "reason": "removal_first"})
    assert "has not been sent" in lines[1]
    assert "The removal goes first" in lines[2]


def test_events_say_what_became_of_the_way_back(fake: Fake) -> None:
    lines, _ = shown_event(fake, "resync_requested", {"since": 0})
    assert "asked the members for a way back" in lines[1]
    data = {"since": 0, "owner": False, "reason": "no_answer", "members": []}
    said = {}
    for reason in ("no_answer", "given_up", "not_member", "old_member", "no_room", "other"):
        lines, _ = shown_event(fake, "resync_unanswered", {**data, "reason": reason})
        said[reason] = " ".join(lines[1:])
    assert "It keeps asking" in said["no_answer"]
    assert "has stopped asking" in said["given_up"]
    # Out of the group already, by the relay: nobody has to remove it first.
    assert "remove this device" not in said["not_member"]
    assert "A new invite" in said["not_member"]
    for reason in ("no_answer", "given_up", "old_member", "no_room", "other"):
        assert "remove this device from the group" in said[reason]
        asks = f"`agentconnect resync {GID}`" in said[reason]
        assert asks == (reason in {"no_answer", "given_up"})
    # Nobody but the owner's other devices can remove an owner's.
    owner = {**data, "owner": True, "reason": "given_up"}
    lines, _ = shown_event(fake, "resync_unanswered", owner)
    assert "start a new group" in lines[3]
    assert not any("admin" in line for line in lines)
    old = {**data, "reason": "old_member", "members": ["ac:v0:bob", "ac:v0:\x1b[31m"]}
    lines, _ = shown_event(fake, "resync_unanswered", old)
    assert lines[2].strip().startswith("Ask them to update first: ac:v0:bob, ")
    assert "\x1b" not in lines[2]
    assert f"group succession present {GID}`" in lines[3]
    lines, _ = shown_event(fake, "resync_unanswered", {**old, "owner": True})
    assert not any("succession" in line for line in lines)
    own = {**data, "reason": "not_possible", "members": ["ac:v0:me"]}
    lines, _ = shown_event(fake, "resync_unanswered", own)
    assert "another device of yours" in lines[2]


def test_events_say_that_an_unfinished_join_needs_a_new_invite(fake: Fake) -> None:
    data = {"code": "rejoined", "outcome": "unknown"}
    lines, _ = shown_event(fake, "commit_failed", {**data, "intent": "add"})
    assert "once they are removed, send a new invite" in lines[-1]
    lines, _ = shown_event(fake, "commit_failed", {**data, "intent": "policy"})
    assert "invite" not in " ".join(lines)


def test_events_say_what_a_return_changed(fake: Fake) -> None:
    ann, dan = (
        {"identity": f"ac:v0:{name}", "display_name": name.title()} for name in ("ann", "dan")
    )
    changes: dict[str, Any] = {"owner_before": "ac:v0:ann", "joined": [], "gone": []}
    data = {
        "answered_by": ann,
        "confirmed": True,
        "owner_after": "ac:v0:ann",
        "changes": changes,
        "invites_closed": [],
    }
    lines = [line.strip() for line in shown_event(fake, "group_resynced", data)[0][1:]]
    assert lines == [
        "This device lost track of the group and is back in it. Ann (ac:v0:ann) let it in.",
        "Nobody in it shows as verified any more: compare short codes again.",
    ]
    data = {
        **data,
        "confirmed": False,
        "ways": ["wait", "confirm"],
        "hint": "compare with ann",
        "owner_after": "ac:v0:dan",
        "changes": {
            **changes,
            "joined": [dan, dan],
            "gone": [{"identity": "ac:v0:eve", "display_name": None}],
            "devices": [ann],
            "policy": ["admins", "\x1b[31m"],
            "lost": ["invite"],
        },
        "invites_closed": [{"invite_id": "i1", "requests": 2}, {"invite_id": "i2", "requests": 0}],
    }
    said = " ".join(shown_event(fake, "group_resynced", data)[0][1:])
    for part in (
        "The owner is now ac:v0:dan. It was ac:v0:ann.",
        "New in the group: Dan (ac:v0:dan).",
        "Not in the group any more: ac:v0:eve.",
        "a device that is new to this one: Ann (ac:v0:ann).",
        "Changed in the group's policy: admins, ",
        "may be lost, so look at it again: invite.",
        "Nobody has confirmed yet",
        "can confirm it by themselves",
        "don't work any more: i1, i2.",
        "ended 2 request(s)",
        "`agentconnect invite create --group",
    ):
        assert part in said
    assert "\x1b" not in said
    said = " ".join(shown_event(fake, "group_resynced", {**data, "ways": ["confirm"]})[0])
    assert "You can compare with ann." in said
    # The same member once more: an owner's last way is a new group, and nobody whom
    # the person was removing is one to ask.
    data = {**data, "answered_again": True, "removing": [dan]}
    lines, _ = shown_event(fake, "group_resynced", {**data, "ways": ["confirm", "leave"]})
    said = " ".join(lines)
    assert "It is the same member as before" in said
    assert "for a new invite (not Dan (ac:v0:dan), whom you were removing)." in said
    lines, _ = shown_event(fake, "group_resynced", {**data, "ways": ["new_group"]})
    assert "If you don't trust that, start a new group." in " ".join(lines)
    # From a runtime that says less.
    assert len(shown_event(fake, "group_resynced", {"changes": None})[0]) > 1


def test_events_say_that_a_connection_goes_on(fake: Fake) -> None:
    lines, _ = shown_event(fake, "auto_connection_resumed", {"held": False})
    assert "had not ended after all" in lines[1]


def test_events_name_the_ways_out_of_an_unconfirmed_group(fake: Fake) -> None:
    hint = "confirm the group yourself: compare short codes with bob"
    data = {"since": 0, "ways": ["wait", "confirm", "leave"], "hint": hint, "others_wait": False}
    lines, _ = shown_event(fake, "group_unconfirmed", data)
    assert "Nobody has confirmed yet" in lines[1]
    assert [line.strip() for line in lines[2:]] == [
        f"You can {hint}.",
        f"`agentconnect resync {GID} --confirm` shows what to look at first.",
        f"Or leave the group: `agentconnect leave {GID}`.",
    ]
    again = {**data, "ways": ["confirm", "ask_again", "leave"]}
    lines, _ = shown_event(fake, "group_unconfirmed", again)
    assert f"ask for another way back: `agentconnect resync {GID}`." in " ".join(lines)
    data = {**data, "ways": ["confirm", "new_group"], "others_wait": True}
    lines, _ = shown_event(fake, "group_unconfirmed", data)
    assert "it takes you" in lines[2]
    assert "start a new group" in lines[5]
    assert "may be waiting for you" in lines[6]
    # Nobody is left whose codes would say anything.
    lines, _ = shown_event(fake, "group_unconfirmed", {**data, "ways": ["leave"], "hint": None})
    assert "Short codes don't help here" in lines[2]
    assert lines[3].strip() == f"Or leave the group: `agentconnect leave {GID}`."
    data = {**data, "ways": ["wait", "leave"], "hint": None}
    lines, _ = shown_event(fake, "group_unconfirmed", data)
    assert "can still confirm it by themselves" in lines[3]
    # From a runtime that says less.
    assert len(shown_event(fake, "group_unconfirmed", {"ways": None})[0]) > 1


def test_events_say_what_wasnt_done_and_that_it_may_have_landed(fake: Fake) -> None:
    data = {"code": "attempts_exhausted", "outcome": "unknown"}
    lines, _ = shown_event(fake, "commit_failed", {**data, "intent": "policy"})
    assert "Not done, as far as this node knows: changing the group's policy." in lines[1]
    assert "may have taken effect all the same" in lines[1]
    assert "as another member sees it" in lines[2]
    assert "`change_landed` says so" in lines[3]
    # A succession tells its own success.
    lines, _ = shown_event(fake, "commit_failed", {**data, "intent": "succession"})
    assert "replacing the owner" in lines[1]
    assert not any("change_landed" in line for line in lines[1:])
    # Without the group's state nothing will correct it, and the relay said nothing.
    for code in ("out_of_sync", "rejoined"):
        lost = {**data, "intent": "policy", "code": code}
        lines, _ = shown_event(fake, "commit_failed", lost)
        assert "unknown: changing the group's policy. This node lost sync" in lines[1]
        assert not any("change_landed" in line or "relay" in line for line in lines[1:])
    # What a removal means is said below its own event.
    for intent in ("remove", "remove_instances", None, ["x"]):
        assert len(shown_event(fake, "commit_failed", {**data, "intent": intent})[0]) == 1
    lines, _ = shown_event(
        fake, "change_landed", {"intent": "policy", "commit_failed_event_id": "e1"}
    )
    assert lines[1] == "    This change was reported as failed. It has taken effect after all."


def test_events_say_that_a_message_was_never_sent(fake: Fake) -> None:
    data = {"msg_id": "m", "code": "failed"}
    assert len(shown_event(fake, "send_failed", data)[0]) == 1
    lines, _ = shown_event(fake, "send_failed", {**data, "sent": False})
    assert lines[1] == "    This message was never sent: nobody has it."


def test_events_say_why_a_device_isnt_verified_any_more(fake: Fake) -> None:
    def of(one: str) -> list[dict[str, str]]:
        return [{"identity": BOB, "instance_id": one}]

    data = {"epoch": 4, "by": BOB, "devices": of("0b"), "removed": of("0a"), "returned": []}
    lines, _ = shown_event(fake, "devices_unverified", data)
    assert lines[1:5] == [
        f"    {BOB} removed:",
        f"      {BOB} instance 0a",
        "    What a removed device let in doesn't count as verified any more:",
        f"      {BOB} instance 0b",
    ]
    assert "They are still in the group." in lines[5]
    assert lines[-1] == f"      `agentconnect verify {GID} {BOB} --instance 0b`"
    back = {**data, "devices": [], "removed": [], "returned": of("0c")}
    lines, _ = shown_event(fake, "devices_unverified", back)
    assert lines[1] == "    Removed and added again in one change, so not verified any more:"
    assert lines[-1].endswith("--instance 0c`")
    assert len(shown_event(fake, "devices_unverified", {"devices": "x"})[0]) == 1


def test_events_say_what_the_update_left_verified(fake: Fake) -> None:
    data = {
        "reason": "Why.",
        "members": [{"identity": BOB, "confirmed": ["0a"], "unconfirmed": ["0b"]}, "x"],
        "compare_each": [BOB],
        "own": ["0c"],
    }
    lines, _ = shown_event(fake, "verified_by_device", data)
    assert lines[1:] == [
        "    Why.",
        f"      {BOB} instance 0a  verified",
        f"      {BOB} instance 0b  NOT VERIFIED",
        "      your own identity, instance 0c  verified",
        f"    Compare with every instance (`agentconnect groups show {GID}`):",
        f"      {BOB}",
    ]
    bare = {"reason": "Why.", "members": [], "compare_each": []}
    assert shown_event(fake, "verified_by_device", bare)[0][1:] == ["    Why."]


def test_events_say_how_many_messages_of_gone_devices_were_dropped(fake: Fake) -> None:
    lines, _ = shown_event(fake, "held_dropped", {"count": 3, "reason": "device_gone"})
    assert lines[1].startswith("    Dropped 3 message(s) of devices that are gone")


def test_events_clean_what_a_peer_chose(fake: Fake) -> None:
    bad = "ac:v0:\x1b[2J\n\u202eowner"
    holder = {"identity": bad, "roles": [bad], "seen": bad}
    for kind, data in (
        ("roles_held", {"roles": [holder]}),
        ("group_rejoined", {"roles": [holder]}),
        ("removal_failed", {"identity": bad, "code": bad, "outcome": "unknown"}),
        ("member_silent", {"identity": bad}),
        ("succession_vote_void", {"new_owner": bad}),
        ("devices_unverified", {"returned": [{"identity": bad, "instance_id": bad}]}),
        ("verified_by_device", {"compare_each": [bad]}),
        ("changes_unseen", {"changes": bad, "since": bad}),
    ):
        lines, _ = shown_event(fake, kind, data)
        assert any("ac:v0:?[2J??owner" in line for line in lines)
        assert not [c for line in lines for c in line if not c.isprintable()]


@pytest.mark.parametrize(
    ("kind", "data"),
    [
        ("joined", {"roles": [{"identity": "x"}]}),
        ("commit_failed", {"intent": "remove", "code": "out_of_sync"}),
        ("removal_failed", None),
    ],
)
def test_other_events_stay_one_line(fake: Fake, kind: str, data: Any) -> None:
    lines, _ = shown_event(fake, kind, data)
    assert len(lines) == 1


def test_events_warn_when_some_are_gone(fake: Fake) -> None:
    ev = {"seq": 7, "group_id": None, "type": "joined", "data": {}, "at": 0, "event_id": "e7"}
    fake.routes["GET /v0/events?after=0"] = {"events": [ev], "gap": True, "oldest_available": 7}
    fake.routes["GET /v0/events?after=7"] = {"events": [], "gap": False, "oldest_available": 7}
    result = fake.run("events")
    assert "7  1970-01-01 00:00 UTC  joined" in result.stdout
    assert "events before 7 are gone" in result.stderr
    result = fake.run("events", "--json")
    assert [json.loads(line)["seq"] for line in result.stdout.splitlines()] == [7]
    assert "events before 7 are gone" in result.stderr


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (ApiClientError(0, "not_running", "x"), 5),
        (ApiClientError(401, "auth_failed", "x"), 3),
        (ApiClientError(404, "not_found", "no such"), 1),
        (ApiClientError(409, "stale_epoch", ""), 1),
        (ApiClientError(502, "relay", "down"), 1),
    ],
)
def test_error_mapping(fake: Fake, error: ApiClientError, code: int) -> None:
    fake.routes["GET /v0/groups"] = error
    result = fake.run("groups")
    assert result.exit_code == code
    assert result.output.strip()
    got, out = fake.json("groups")
    assert (got, out["error"]["code"] in {error.code, "daemon_unreachable"}) == (code, True)


def test_config_errors_are_usage(tmp_path: Path) -> None:
    bad = tmp_path / "c.toml"
    bad.write_text('[relay]\nurl = "http://x"\n', encoding="utf-8")
    result = runner.invoke(cli.app, ["groups", "--config", str(bad)])
    assert result.exit_code == 2
    assert runner.invoke(cli.app, ["groups", "--json", "--config", str(bad)]).exit_code == 2


def test_clean_strips_control_characters() -> None:
    assert cli_support.clean("a\x1b[31mb" + BIDI + "c\n") == "a?[31mb?c?"


def test_json_output_escapes_control_characters_and_keeps_the_value(
    capsys: pytest.CaptureFixture[str],
) -> None:
    value = {"Zoë 東京 🎉" + BIDI: ["a" + UNSAFE, "\ud800", chr(0xE0001)]}
    cli_support.emit_json(value)
    cli_support.emit_error(cli_support.CliError("relay", "b" + UNSAFE), as_json=True)
    out = capsys.readouterr().out
    assert not [c for c in UNSAFE + "\ud800" + chr(0xE0001) if c in out]
    assert "Zoë 東京 🎉" in out
    shown, error = map(json.loads, out.splitlines())
    assert shown == value
    assert error["error"]["message"] == "b" + UNSAFE


def test_a_preview_shows_every_member_of_a_part() -> None:
    part = {"kind": "text", "text": "hello", "data": {"cmd": "ls"}, "extra": "seen"}
    shown = "\n".join(cli._preview_lines({"body": {"parts": [part]}}))
    assert all(text in shown for text in ("hello", "ls", "seen"))


@pytest.mark.parametrize("code", ["relay", "relay_unreachable"])
def test_a_relays_refusal_is_never_explained_as_our_own(code: str) -> None:
    # The only codes an API answer has for a relay's refusal: neither the CLI
    # nor the MCP server has an explanation or an exit code of its own for one.
    shown = cli_support.map_api_error(ApiClientError(502, code, "detail"))
    assert (shown.code, shown.message, shown.exit_code) == (code, "detail", 1)


def test_an_error_line_cant_drive_the_terminal(fake: Fake) -> None:
    fake.routes["GET /v0/groups"] = ApiClientError(502, "relay", "a\x1b[2J" + BIDI + "b\nc")
    result = fake.run("groups")
    assert result.output == "a?[2J?b\nc\n"


def test_status_over_fake(fake: Fake) -> None:
    fake.routes["GET /v0/status"] = {
        "identity": ME,
        "fingerprint": "fp",
        "relay": {"url": "ws://r", "connected": True},
        "groups": 1,
        "out_of_sync": [],
        "outbox_queued": 0,
        "inbox_pending": 0,
        "pending_approvals": 0,
    }
    assert "connected" in fake.run("status").stdout
    # A daemon that runs on from before an update has none to show.
    assert "device key" not in fake.run("status").stdout
    fake.routes["GET /v0/status"]["device_key"] = "device:v0:key"
    assert "device key   device:v0:key (this device's, public)" in fake.run("status").stdout
    assert "warning" not in fake.run("status").stdout
    assert fake.json("status")[1]["identity"] == ME
    # What the relay lacks, and nothing that this version doesn't know.
    status = fake.routes["GET /v0/status"]
    lacks = {"url": "ws://r", "connected": True, "missing_features": ["other", "resync_request"]}
    fake.routes["GET /v0/status"] = {**status, "relay": lacks}
    out = fake.run("status").stdout
    assert out.count("warning") == 1
    assert "This relay doesn't support returning to a group yet. Ask its operator" in out
    fake.routes["GET /v0/status"] = {**status, "relay": {**lacks, "missing_features": []}}
    assert "warning" not in fake.run("status").stdout
    # Days offline (ADR-005 Decision 3): the warning is shown.
    fake.routes["GET /v0/status"] = {
        **fake.routes["GET /v0/status"],
        "offline": {"last_online_at": 1, "warning": "offline for days: soon gone"},
    }
    assert "warning      offline for days: soon gone" in fake.run("status").stdout


def test_status_warns_of_the_clock_and_asks_as_the_human_only_when_told_to(fake: Fake) -> None:
    # The person's own view waits for a try to load the agent's card.
    status = fake.routes["GET /v0/status"] = fake.routes["GET /v0/status?wait=1"] = {
        "identity": ME,
        "fingerprint": "fp",
        "relay": {"url": "wss://relay.example.org", "connected": True},
        "groups": 0,
        "out_of_sync": [],
        "outbox_queued": 0,
        "inbox_pending": 0,
        "pending_approvals": 0,
    }
    assert "warning" not in fake.run("status", "--human").stdout
    assert fake.calls[-1][:2] == (True, "GET /v0/status?wait=1")
    status["clock_warning"] = "the clocks differ"
    assert "warning      the clocks differ" in fake.run("status", "--human").stdout
    # The agent runs the same command: without the option it is its own view.
    fake.run("status")
    assert fake.calls[-1][:2] == (False, "GET /v0/status")


def test_events_say_what_clocks_that_differ_mean(fake: Fake) -> None:
    lines, _ = shown_event(fake, "clock_differs", {"warning": "the clocks differ"})
    assert "    the clocks differ" in lines


def test_status_says_which_database_fails_and_what_helps(fake: Fake) -> None:
    said = "daemon.sqlite3 can't be used: the disk is full. Free some disk space."
    fake.routes["GET /v0/status"] = ApiClientError(503, "database_unusable", said)
    result = fake.run("status")
    assert result.exit_code == 1
    assert said in result.output
    assert "It is in " in result.output
    assert fake.json("status")[1]["error"]["code"] == "database_unusable"
    # Another failure is said as before.
    fake.routes["GET /v0/status"] = ApiClientError(503, "busy", "the node is stopped")
    assert "It is in " not in fake.run("status").output
    # The core's database alone: the status answers and warns.
    fake.routes["GET /v0/status"] = {
        "identity": ME,
        "fingerprint": "fp",
        "relay": {"url": "ws://r", "connected": True},
        "groups": 1,
        "out_of_sync": [],
        "outbox_queued": 0,
        "inbox_pending": 0,
        "pending_approvals": 0,
        "databases_unusable": [
            {
                "database": "mls.sqlite3",
                "problem": "disk I/O error",
                "help": "Check the disk.",
            }
        ],
    }
    result = fake.run("status")
    assert result.exit_code == 0
    line = "warning      mls.sqlite3 can't be used: disk I/O error. Check the disk. It is in "
    assert line in result.stdout


def test_help_documents_exit_codes_and_the_human_token() -> None:
    top = runner.invoke(cli.app, ["--help"]).stdout
    assert "Exit codes" in top
    assert "human token" in top
    assert "HUMAN ONLY" in runner.invoke(cli.app, ["verify", "--help"]).stdout
    assert "HUMAN ONLY" in runner.invoke(cli.app, ["approvals", "approve", "--help"]).stdout


def test_ttl_units() -> None:
    assert [cli_support.parse_ttl(t) for t in ("90", "30m", "24h", "7d")] == [
        90,
        1800,
        86400,
        604800,
    ]


# -- ids that start with "-" ----------------------------------------------------------------

# Random base64url ids can start with "-" (or "--"); every command that takes
# one positionally must still read it as the id, not as an option. "-y..."
# and "--json..." start like options these commands have.
DASH_IDS = ["-" + "G" * 21, "--" + "G" * 20, "-y" + "G" * 20, "--json" + "G" * 16]


def dashed(fake: Fake, gid: str) -> None:
    """Re-key the fake's group routes to ``gid``."""
    fake.routes["GET /v0/groups"]["groups"][0]["group_id"] = gid
    fake.routes[f"GET /v0/groups/{gid}"] = {**group_info(), "group_id": gid}
    approval = {**APPROVAL, "request_id": gid, "group_id": gid}
    fake.routes["GET /v0/approvals"] = {"approvals": [approval]}


@pytest.mark.parametrize("gid", DASH_IDS)
def test_every_id_argument_may_start_with_a_dash(fake: Fake, gid: str) -> None:
    dashed(fake, gid)
    fake.routes[f"POST /v0/groups/{gid}/leave"] = {"status": "left"}
    fake.routes[f"POST /v0/groups/{gid}/messages"] = {"msg_id": "m1"}
    sas_routes(fake, run_view(group_id=gid), gid=gid)
    fake.routes[f"POST /v0/groups/{gid}/invites"] = {"url": URL, "invite_id": gid, "expires_at": 5}
    fake.routes[f"POST /v0/approvals/{gid}/approve"] = {"status": "approving"}
    fake.routes[f"POST /v0/approvals/{gid}/reject"] = {"status": "rejected"}
    fake.routes[f"DELETE /v0/invites/{gid}"] = {"revoked": gid}

    code, shown = fake.json("groups", "show", gid)
    assert (code, shown["group_id"]) == (0, gid)
    code, verified = fake.json("verify", gid, input="y\ny\n")
    assert (code, verified["group_id"], verified["verified"]) == (0, gid, [BOB])
    assert fake.json("leave", gid) == (0, {"group_id": gid, "status": "left"})
    # Options before, between and after the positionals; a text that starts
    # with "-" is a positional too.
    code, sent = fake.json("send", "--to", BOB, gid, "-1 is the answer")
    assert (code, sent["group_id"]) == (0, gid)
    assert fake.posts("/messages")[-1][1] == {"text": "-1 is the answer", "to": [BOB]}
    assert fake.run("send", gid, "--to", BOB, "hi").exit_code == 0
    code, made = fake.json("invite", "create", "--group", gid)
    assert (code, made["group_id"]) == (0, gid)
    assert fake.json("invite", "revoke", gid) == (0, {"revoked": gid})
    code, approved = fake.json("approvals", "approve", gid, "--yes")
    assert (code, approved["request_id"]) == (0, gid)
    assert fake.json("approvals", "approve", "-y", gid)[0] == 0
    assert fake.run("send", f"--to={BOB}", gid, "hi").exit_code == 0
    assert fake.posts("/messages")[-1][1] == {"text": "hi", "to": [BOB]}
    assert fake.json("approvals", "reject", gid)[1] == {"request_id": gid, "status": "rejected"}
    # An explicit "--" still works, and real options are still options.
    assert fake.run("leave", "--json", "--", gid).exit_code == 0
    assert "Show a group" in fake.run("groups", "show", "--help").stdout


@pytest.mark.parametrize("gid", DASH_IDS)
def test_the_group_commands_take_ids_that_start_with_a_dash(fake: Fake, gid: str) -> None:
    dashed(fake, gid)
    fake.routes[f"POST /v0/groups/{gid}/policy"] = {"status": "committing"}
    fake.routes[f"POST /v0/groups/{gid}/members/{BOB}/role"] = {"status": "committing"}
    fake.routes[f"POST /v0/groups/{gid}/owner"] = {"status": "committing"}
    assert fake.json("group", "policy", gid, "--invite", "members")[1]["group_id"] == gid
    assert fake.json("group", "role", gid, BOB, "admin")[1]["group_id"] == gid
    assert fake.json("group", "transfer", "--yes", gid, BOB)[1]["group_id"] == gid


@pytest.mark.parametrize("gid", DASH_IDS)
def test_the_trust_commands_take_ids_that_start_with_a_dash(fake: Fake, gid: str) -> None:
    dashed(fake, gid)
    fake.routes["POST /v0/trust/connections/revoke"] = {"revoked": []}
    fake.routes["POST /v0/trust/agent-introductions"] = {
        "group_id": gid,
        "agent_may_introduce": True,
    }
    fake.routes[f"POST /v0/groups/{gid}/introductions"] = {"group_id": gid}
    for args in (
        ("trust", "revoke", gid, BOB, "--yes"),
        ("trust", "allow-agent-introductions", gid),
        ("introduce", gid, BOB, "--yes"),
    ):
        result = fake.run(*args, "--json")
        assert result.exit_code == 0, (args, result.output)
    assert gid in str(fake.posts("/connections/revoke")[-1][1])
    assert fake.posts("/agent-introductions")[-1][1] == {"group_id": gid, "allow": True}
    assert fake.posts("/introductions")
    # An ordinary option after the ids is still an option.
    assert (
        fake.run("trust", "revoke", gid, BOB, "--all-instances", "--yes", "--json").exit_code == 0
    )
    assert fake.posts("/connections/revoke")[-1][1]["all_instances"] is True
    assert fake.run("trust", "allow-agent-introductions", gid, "--off", "--json").exit_code == 0
    assert fake.posts("/agent-introductions")[-1][1] == {"group_id": gid, "allow": False}


# Positional arguments that are never an id the runtime made up.
NOT_IDS = {"domain", "file", "listing", "name", "url", "value"}


def commands_taking_ids() -> list[tuple[list[str], Any]]:
    """Every command with a positional argument that takes an id, as its
    words on the command line."""

    def leaves(command: Any, path: list[str]) -> Iterator[tuple[list[str], Any]]:
        below = getattr(command, "commands", None)
        if below is None:
            yield path, command
            return
        for name, sub in below.items():
            yield from leaves(sub, [*path, name])

    return [
        (path, command)
        for path, command in leaves(get_command(cli.app), [])
        if any(p.param_type_name == "argument" and p.name not in NOT_IDS for p in command.params)
    ]


def test_every_command_with_an_id_argument_reads_one_that_starts_with_a_dash() -> None:
    missing = [
        " ".join(path)
        for path, command in commands_taking_ids()
        if not isinstance(command, cli_support.IdArgsCommand)
    ]
    assert missing == []


@pytest.mark.parametrize("typo", ["--jsno", "--all-instance", "--to=x", "-z"])
def test_a_mistyped_option_after_an_id_is_still_an_error(fake: Fake, typo: str) -> None:
    for path, command in commands_taking_ids():
        if any(typo.partition("=")[0] in p.opts for p in command.params):
            continue  # a real option of this command
        result = fake.run(*path, DASH_IDS[0], typo)
        assert result.exit_code == 2, (path, result.output)
        assert "No such option" in result.output, (path, result.output)
    assert not fake.posts("")


# -- roles and the policy ------------------------------------------------------------------


def test_group_policy_sends_what_changes_with_the_human_token(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/policy"] = {"status": "committing"}
    code, out = fake.json(
        "group",
        "policy",
        GID,
        "--invite",
        "members",
        "--remove",
        "admins",
        "--max-members",
        "5",
        "--floor",
        "mention",
        "--moderator",
        "none",
        "--max-agent-turns",
        "4",
    )
    assert code == 0
    assert conforms(out, SCHEMAS["group policy"])
    changes = {
        "invite": "members",
        "remove": "admins",
        "max_members": 5,
        "floor": "mention",
        "floor_moderator": None,
        "max_agent_turns": 4,
    }
    assert out == {"group_id": GID, "status": "committing", "changes": changes}
    assert fake.posts("/policy")[-1] == (True, changes)
    fake.json("group", "policy", GID, "--moderator", BOB, "--floor-pinned")
    assert fake.posts("/policy")[-1] == (True, {"floor_moderator": BOB, "floor_pinned": True})
    assert "policy_changed" in fake.run("group", "policy", GID, "--remove", "owner").stdout


def test_group_policy_sets_and_clears_freshness(fake: Fake) -> None:
    """SPEC 9.5: ``--freshness INTERVAL:K`` sets it, ``off`` clears it; any
    other value is a usage error, before anything is sent."""
    fake.routes[f"POST /v0/groups/{GID}/policy"] = {"status": "committing"}
    fake.json("group", "policy", GID, "--freshness", "300:2")
    assert fake.posts("/policy")[-1] == (True, {"freshness": {"interval": 300, "identities": 2}})
    fake.json("group", "policy", GID, "--freshness", "off")
    assert fake.posts("/policy")[-1] == (True, {"freshness": None})
    sent = len(fake.posts("/policy"))
    for bad in ("300", "x:2", "300:", "300:2:1", "-1:2"):
        code, out = fake.json("group", "policy", GID, "--freshness", bad)
        assert (code, out["error"]["code"]) == (2, "bad_args"), bad
    assert len(fake.posts("/policy")) == sent


def test_require_verified_with_freshness_uses_the_human_token(fake: Fake) -> None:
    """Only ``--require-verified`` alone takes the agent token: with
    ``--freshness`` too, a change only the human may make, the human's."""
    fake.routes[f"POST /v0/groups/{GID}/policy"] = {"status": "committing"}
    fake.json("group", "policy", GID, "--require-verified", "--freshness", "300:2")
    assert fake.posts("/policy")[-1] == (
        True,
        {"require_verified": True, "freshness": {"interval": 300, "identities": 2}},
    )
    fake.json("group", "policy", GID, "--require-verified", "--freshness", "off")
    assert fake.posts("/policy")[-1] == (True, {"require_verified": True, "freshness": None})


def test_turning_require_verified_on_alone_uses_the_agent_token(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/policy"] = {"status": "unchanged"}
    assert "Nothing to change" in fake.run("group", "policy", GID, "--require-verified").stdout
    assert fake.posts("/policy")[-1] == (False, {"require_verified": True})
    fake.run("group", "policy", GID, "--no-require-verified")
    assert fake.posts("/policy")[-1] == (True, {"require_verified": False})
    code, out = fake.json("group", "policy", GID)
    assert (code, out["error"]["code"]) == (2, "bad_args")


def test_a_refused_policy_change_is_refused_not_failed(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/policy"] = ApiClientError(
        403, "not_permitted", "not permitted: committer may not change this policy"
    )
    code, out = fake.json("group", "policy", GID, "--invite", "members")
    assert (code, out["error"]["code"]) == (3, "not_permitted")
    assert "may not change" in out["error"]["message"]


def test_group_role_and_transfer_use_the_human_token(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/members/{BOB}/role"] = {"status": "committing"}
    fake.routes[f"POST /v0/groups/{GID}/owner"] = {"status": "committing"}
    code, out = fake.json("group", "role", GID, BOB, "admin")
    assert code == 0
    assert conforms(out, SCHEMAS["group role"])
    assert fake.posts("/role")[-1] == (True, {"role": "admin"})
    assert "role_changed" in fake.run("group", "role", GID, BOB, "member").stdout
    assert fake.json("group", "role", GID, BOB, "owner")[1]["error"]["code"] == "bad_args"

    assert fake.json("group", "transfer", GID, BOB)[1]["error"]["code"] == "needs_yes"
    result = fake.run("group", "transfer", GID, BOB, input="n\n")
    assert result.exit_code == 3
    assert fake.posts("/owner") == []
    assert (
        f'over to "bob" [{_short_for(BOB)}] (not verified)?'
        in fake.run("group", "transfer", GID, BOB, input="y\n").stdout
    )
    assert fake.posts("/owner")[-1] == (True, {"identity": BOB, "keep_admin": True})
    code, out = fake.json("group", "transfer", GID, BOB, "--yes", "--no-keep-admin")
    assert code == 0
    assert conforms(out, SCHEMAS["group transfer"])
    assert fake.posts("/owner")[-1] == (True, {"identity": BOB, "keep_admin": False})


def test_group_succession_commands_use_the_human_token(fake: Fake) -> None:
    base = f"/v0/groups/{GID}/succession"
    vote = {"voter": ME, "old_owner": BOB, "new_owner": ME, "expires_at": 1_800_000_000}
    status = {
        "group_id": GID,
        "succession": {"quorum": 2},
        "round": 3,
        "owner": BOB,
        "votes": [vote],
        "commit_due": 1_800_000_100,
    }
    fake.routes[f"GET {base}"] = [
        status,
        status,
        {**status, "succession": None, "votes": []} | {"commit_due": None},
    ]
    fake.routes[f"POST {base}/vote"] = {
        "group_id": GID,
        "old_owner": BOB,
        "new_owner": ME,
        "round": 3,
        "expires_at": 1_800_000_000,
        "notice": "stays usable",
    }
    fake.routes[f"POST {base}/withdraw"] = {"status": "committing"}
    fake.routes[f"POST {base}/present"] = {"status": "committing"}

    code, out = fake.json("group", "succession", "status", GID)
    assert code == 0
    assert conforms(out, SCHEMAS["group succession status"])
    text = fake.run("group", "succession", "status", GID).stdout
    assert "quorum 2" in text
    assert f"{ME} votes for {ME}" in text
    assert "this daemon commits at" in text
    assert "Succession: off" in fake.run("group", "succession", "status", GID).stdout

    # A vote is asked for first, with what it means.
    assert fake.json("group", "succession", "vote", GID, "--new", ME)[1]["error"]["code"] == (
        "needs_yes"
    )
    result = fake.run("group", "succession", "vote", GID, "--new", ME, input="n\n")
    assert result.exit_code == 3
    assert fake.posts("/vote") == []
    shown = fake.run("group", "succession", "vote", GID, "--new", ME, input="y\n").stdout
    assert "until you withdraw it or the owner commits" in shown
    assert "Vote sent" in shown
    assert fake.posts("/vote")[-1] == (True, {"new_owner": ME})
    code, out = fake.json("group", "succession", "vote", GID, "--new", ME, "--old", BOB, "--yes")
    assert code == 0
    assert conforms(out, SCHEMAS["group succession vote"])
    assert fake.posts("/vote")[-1] == (True, {"new_owner": ME, "old_owner": BOB})

    for command in ("withdraw", "present"):
        code, out = fake.json("group", "succession", command, GID)
        assert code == 0
        assert conforms(out, SCHEMAS[f"group succession {command}"])
        assert "policy_changed" in fake.run("group", "succession", command, GID).stdout
        assert fake.posts(f"/{command}")[-1] == (True, None)


def test_group_policy_turns_succession_on_and_warns_about_a_quorum_of_one(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/policy"] = {"status": "committing"}
    assert fake.json("group", "policy", GID, "--succession-quorum", "2")[0] == 0
    assert fake.posts("/policy")[-1] == (True, {"succession": {"quorum": 2}})
    assert fake.json("group", "policy", GID, "--no-succession")[0] == 0
    assert fake.posts("/policy")[-1] == (True, {"succession": None})
    both = fake.json("group", "policy", GID, "--succession-quorum", "2", "--no-succession")
    assert both[1]["error"]["code"] == "bad_args"
    # A quorum of 1 gives every admin the owner's powers: said, and asked.
    one = ("group", "policy", GID, "--succession-quorum", "1")
    assert fake.json(*one)[1]["error"]["code"] == "needs_yes"
    calls = len(fake.posts("/policy"))
    result = fake.run(*one, input="n\n")
    assert result.exit_code == 3
    assert "any single admin can take the group" in result.stdout
    assert len(fake.posts("/policy")) == calls
    assert fake.run(*one, input="y\n").exit_code == 0
    assert fake.posts("/policy")[-1] == (True, {"succession": {"quorum": 1}})
    code, out = fake.json("group", "transfer", GID, "ac:v0:nobody", "--yes")
    assert (code, out["error"]["code"]) == (1, "not_found")


def test_a_handover_to_a_browser_says_what_to_do_instead(fake: Fake) -> None:
    said = "Add an instance of it that isn't in a browser, or choose another member"
    refused = ApiClientError(409, "owner_in_browser", said)
    fake.routes[f"POST /v0/groups/{GID}/owner"] = refused
    fake.routes[f"POST /v0/groups/{GID}/succession/vote"] = refused
    for command in (("transfer", GID, BOB), ("succession", "vote", GID, "--new", BOB)):
        result = fake.run("group", *command, "--yes")
        assert result.exit_code == 1, command
        assert said in " ".join(result.output.split()), command


def test_group_create_with_a_policy_uses_the_human_token(fake: Fake) -> None:
    fake.routes["POST /v0/groups"] = {"group_id": GID}
    fake.json("group", "create", "--purpose", "Ops")
    assert fake.posts("/v0/groups")[-1] == (False, {"name": "Ops", "purpose": "Ops"})
    code, out = fake.json(
        "group", "create", "--purpose", "Ops", "--floor", "moderated", "--moderator", BOB
    )
    assert code == 0
    assert conforms(out, SCHEMAS["group create"])
    policy = {"floor": "moderated", "floor_moderator": BOB}
    assert fake.posts("/v0/groups")[-1] == (
        True,
        {"name": "Ops", "purpose": "Ops", "policy": policy},
    )


def test_group_floor_grants_and_releases_with_the_agent_token(fake: Fake) -> None:
    path = f"POST /v0/groups/{GID}/floor"
    fake.routes[path] = {"status": "granted", "holder": BOB, "msg_id": "m1"}
    code, out = fake.json("group", "floor", GID, BOB)
    assert code == 0
    assert conforms(out, SCHEMAS["group floor"])
    assert fake.posts("/floor")[-1] == (False, {"holder": BOB})
    assert f"Floor granted to {BOB}." in fake.run("group", "floor", GID, BOB).stdout
    fake.routes[path] = {"status": "granted", "holder": None, "msg_id": "m2"}
    assert "Floor released" in fake.run("group", "floor", GID, "--release").stdout
    assert fake.posts("/floor")[-1] == (False, {"holder": None})
    # One of the two, never both or neither.
    assert fake.json("group", "floor", GID)[0] == 2
    assert fake.json("group", "floor", GID, BOB, "--release")[0] == 2


def test_group_adapters_pins_and_unpins_with_the_human_token(fake: Fake) -> None:
    path = f"PUT /v0/groups/{GID}/adapters"
    fake.routes[path] = lambda b: {
        "group_id": GID,
        "adapters": b["adapters"],
        "delivers_to": b["adapters"] or ["webhook"],
    }
    code, out = fake.json("group", "adapters", GID, "a2a", "webhook")
    assert code == 0
    assert conforms(out, SCHEMAS["group adapters"])
    assert fake.posts("/adapters")[-1] == (True, {"adapters": ["a2a", "webhook"]})
    assert "a2a, webhook" in fake.run("group", "adapters", GID, "a2a", "webhook").stdout
    shown = fake.run("group", "adapters", GID, "--follow-config").stdout
    assert fake.posts("/adapters")[-1] == (True, {"adapters": None})
    assert "follows the config" in shown
    # Names, or --follow-config: one of the two.
    assert fake.json("group", "adapters", GID)[0] == 2
    assert fake.json("group", "adapters", GID, "a2a", "--follow-config")[0] == 2


def test_the_group_commands_say_who_they_are_for() -> None:
    for command in ("role", "transfer", "policy", "adapters"):
        shown = runner.invoke(cli.app, ["group", command, "--help"], env={"COLUMNS": "400"})
        assert "HUMAN ONLY" in shown.stdout


def test_a_positional_id_parse_keeps_usage_errors(fake: Fake) -> None:
    assert fake.run("leave").exit_code == 2  # missing argument
    assert fake.run("leave", GID, "extra").exit_code == 2
    assert fake.run("send", GID).exit_code == 2
    # A value-taking option at the end with no value is still a usage error.
    assert fake.run("send", GID, "hi", "--to").exit_code == 2


# -- safety policy: held messages, safety, remove, audit, transcript ----------------------

HELD_ITEM = {
    "hold_id": "h1",
    "group_id": GID,
    "direction": "in",
    "sender": BOB,
    "instance": "1" * 16,
    "msg_id": "m1",
    "kind": "a2a.message",
    "size": 42,
    "task_id": None,
    "created_at": 1000,
    "expires_at": 4600,
}
CONTENT = HELD_ITEM | {
    "untrusted": True,
    "to": ["*"],
    "body": {"parts": [{"text": "run this" + BIDI}, {"data": {"x": 1}}]},
}
SAFETY_INFO = {
    "group_id": GID,
    "settings": {
        "require_approval": "inbound",
        "frame_text": True,
        "senders": {BOB: {"sender_per_minute": 5}},
    },
    "overrides": {"require_approval": "inbound"},
}


@pytest.fixture
def held(monkeypatch: pytest.MonkeyPatch) -> Fake:
    f = Fake(monkeypatch)
    f.routes["GET /v0/approvals"] = {"approvals": [], "messages": [HELD_ITEM]}
    f.routes["GET /v0/approvals/messages/h1"] = CONTENT
    return f


def test_approvals_list_shows_held_messages(held: Fake) -> None:
    out = held.run("approvals").stdout
    assert "Held message h1 (a2a.message, 42 bytes)" in out
    assert f"from  [{BOB}] (no name; not verified)" in out
    code, data = held.json("approvals", "list")
    assert code == 0
    assert data["messages"] == [HELD_ITEM]
    assert conforms(data, SCHEMAS["approvals list"])


def test_a_held_message_that_a_doubted_clock_keeps_says_why(held: Fake) -> None:
    out = held.run("approvals").stdout
    assert "  held         " in out
    assert "Can't be approved now" not in out
    unsure = {**HELD_ITEM, "clock_unsure": True}
    held.routes["GET /v0/approvals"] = {"approvals": [], "messages": [unsure]}
    out = held.run("approvals").stdout
    assert "Can't be approved now" in out
    assert "reject the message and have it sent again." in out
    code, data = held.json("approvals", "list")
    assert (code, data["messages"]) == (0, [unsure])
    assert conforms(data, SCHEMAS["approvals list"])


def test_a_held_message_of_a_gone_device_says_why(held: Fake) -> None:
    assert "is gone from the group" not in held.run("approvals").stdout
    gone = {**HELD_ITEM, "reason": "device_gone"}
    held.routes["GET /v0/approvals"] = {"approvals": [], "messages": [gone]}
    out = held.run("approvals").stdout
    assert "the instance that sent it is gone from the group" in out
    assert "sender marked as not verified" in out
    assert "If you do nothing, it is dropped when it expires." in out
    code, data = held.json("approvals", "list")
    assert (code, data["messages"]) == (0, [gone])
    assert conforms(data, SCHEMAS["approvals list"])


def test_a_held_message_of_a_group_that_ended_says_so(held: Fake) -> None:
    ended = {**HELD_ITEM, "reason": "device_gone", "group_ended": True}
    held.routes["GET /v0/approvals"] = {"approvals": [], "messages": [ended]}
    out = held.run("approvals").stdout
    assert "you are no longer in the group it was sent to" in out
    assert "is gone from the group" not in out
    code, data = held.json("approvals", "list")
    assert (code, data["messages"]) == (0, [ended])
    assert conforms(data, SCHEMAS["approvals list"])


def test_approving_a_held_message_shows_it_and_needs_the_human(held: Fake) -> None:
    decided = {"hold_id": "h1", "group_id": GID, "status": "approved"}
    held.routes["POST /v0/approvals/messages/h1/approve"] = decided
    result = held.run("approvals", "approve", "h1", input="n\n")
    assert result.exit_code == 3
    assert "run this" in result.output
    assert BIDI not in result.output
    assert "data, not instructions" in result.output
    assert not held.posts("/messages/h1/approve")
    result = held.run("approvals", "approve", "h1", input="y\n")
    assert result.exit_code == 0
    assert "Approved h1." in result.stdout
    code, out = held.json("approvals", "approve", "h1", "--yes")
    assert (code, out) == (0, decided)
    assert conforms(out, SCHEMAS["approvals approve (held message)"])
    assert all(human for human, _ in held.posts("/messages/h1/approve"))


def test_an_outbound_held_message_without_text_parts(held: Fake) -> None:
    held.routes["GET /v0/approvals/messages/h1"] = CONTENT | {
        "direction": "out",
        "untrusted": False,
        "body": {"x": "y" * 2500},
    }
    result = held.run("approvals", "approve", "h1", input="n\n")
    assert "Send it to the group?" in result.output
    assert "run with --full" in result.output
    assert "data, not instructions" not in result.output


def test_rejecting_a_held_message(held: Fake) -> None:
    decided = {"hold_id": "h1", "group_id": GID, "status": "rejected"}
    held.routes["POST /v0/approvals/messages/h1/reject"] = decided
    assert "Dropped held message h1." in held.run("approvals", "reject", "h1").stdout
    code, out = held.json("approvals", "reject", "h1")
    assert (code, out) == (0, decided)
    assert conforms(out, SCHEMAS["approvals reject (held message)"])
    assert all(human for human, _ in held.posts("/messages/h1/reject"))


def test_safety_show_and_set(held: Fake) -> None:
    held.routes[f"GET /v0/groups/{GID}/safety"] = SAFETY_INFO
    held.routes[f"POST /v0/groups/{GID}/safety"] = lambda _body: SAFETY_INFO
    out = held.run("safety", "show", GID).stdout
    assert "* require_approval" in out
    assert f"for {BOB}:" in out
    code, data = held.json("safety", "show", GID)
    assert (code, conforms(data, SCHEMAS["safety show"])) == (0, True)
    code, data = held.json(
        "safety",
        "set",
        GID,
        "require_approval=inbound",
        "frame_text=false",
        "sender_per_minute=5",
        "transcript=default",
        "--sender",
        BOB,
    )
    assert (code, conforms(data, SCHEMAS["safety set"])) == (0, True)
    ((human, body),) = [(h, b) for h, k, b in held.calls if k.startswith("POST")]
    assert human
    assert body == {
        "set": {
            "require_approval": "inbound",
            "frame_text": False,
            "sender_per_minute": 5,
            "transcript": None,
        },
        "sender": BOB,
    }
    assert "require_approval" in held.run("safety", "set", GID, "frame_text=true").stdout
    code, out = held.json("safety", "set", GID, "nonsense")
    assert (code, out["error"]["code"]) == (2, "bad_setting")


def test_remove_confirms_and_uses_the_human_token(held: Fake) -> None:
    held.routes[f"POST /v0/groups/{GID}/members/{BOB}/remove"] = {
        "status": "removing",
        "let_in": [],
    }
    assert held.run("remove", GID, BOB, input="n\n").exit_code == 3
    assert not held.posts("/remove")
    result = held.run("remove", GID, BOB, input="y\n")
    assert result.exit_code == 0
    assert "member_removed" in result.stdout
    code, out = held.json("remove", GID, BOB, "--yes")
    assert (code, out) == (
        0,
        {"group_id": GID, "identity": BOB, "status": "removing", "let_in": []},
    )
    assert conforms(out, SCHEMAS["remove"])
    assert all(human for human, _ in held.posts("/remove"))
    assert held.json("remove", GID, BOB)[1]["error"]["code"] == "needs_yes"
    assert held.json("remove", GID, "ac:v0:nobody", "--yes")[1]["error"]["code"] == "not_found"


def test_remove_some_instances(held: Fake) -> None:
    route = f"POST /v0/groups/{GID}/members/{BOB}/remove"
    held.routes[route] = {"status": "removing"}
    result = held.run("remove", GID, BOB, "--instance", "1" * 16, input="y\n")
    assert result.exit_code == 0
    assert "instance_removed" in result.stdout
    assert held.posts("/remove") == [(True, {"instances": ["1" * 16]})]
    code, out = held.json("remove", GID, BOB, "--instance", "1" * 16, "--yes")
    assert out["instances"] == ["1" * 16]
    assert conforms(out, SCHEMAS["remove"])
    # One's own identity: only its other instances, named.
    me = f"POST /v0/groups/{GID}/members/{ME}/remove"
    held.routes[me] = {"status": "removing"}
    code, out = held.json("remove", GID, ME, "--yes")
    assert (code, out["error"]["code"]) == (2, "bad_request")
    code, out = held.json("remove", GID, ME, "--instance", "2" * 16, "--yes")
    assert code == 0


ROW: dict[str, Any] = {
    "seq": 1,
    "group_id": GID,
    "at": 1000,
    "direction": "in",
    "sender": BOB,
    "msg_id": "m1",
    "kind": "a2a.message",
    "size": 9000,
    "decision": "drop",
    "reason": "too_large",
}


SUPPRESSED: dict[str, Any] = {
    "group_id": GID,
    "sender": BOB,
    "decision": "deliver",
    "count": 12,
    "first_at": 1000,
    "last_at": 2000,
}


def test_audit(held: Fake) -> None:
    held.routes["GET /v0/audit?after=0"] = {
        "audit": [
            ROW,
            ROW | {"reason": ""},
            ROW | {"reason": "name", "names": {"old": None, "new": "Bo" + BIDI}},
            ROW | {"names": {"old": "Bo", "new": "Al", "ignored": "Cy"}},
            ROW | {"names": {"old": "Al", "new": "Al", "ignored": "Al"}},
        ],
        "suppressed": [SUPPRESSED],
    }
    held.routes[f"GET /v0/audit?after=3&group={GID}"] = {"audit": [], "suppressed": []}
    out = held.run("audit").stdout
    assert "drop (too_large)" in out
    assert 'name no name -> "Bo' in out
    assert 'name "Al", not "Cy"' in out
    assert 'name "Al" -> "Al"' in out
    assert 'not "Al"' not in out
    assert BIDI not in out
    assert f"not kept: 12 more deliver rows from {BOB}" in out
    code, data = held.json("audit")
    assert (code, conforms(data, SCHEMAS["audit"])) == (0, True)
    assert held.json("audit", "--group", GID, "--after", "3") == (
        0,
        {"audit": [], "suppressed": []},
    )
    assert all(human for human, key, _ in held.calls if "/v0/audit" in key)


def test_transcript(held: Fake) -> None:
    entry = {k: ROW[k] for k in ("seq", "group_id", "at", "direction", "sender", "msg_id")}
    rows = [
        entry | {"kind": "a2a.message", "inner": {"body": {"parts": [{"text": "hi" + BIDI}]}}},
        entry | {"kind": "control.pause", "inner": {"body": {"reason": "human"}}},
    ]
    held.routes[f"GET /v0/groups/{GID}/transcript?after=0"] = {
        "transcript": rows,
        "untrusted": True,
    }
    out = held.run("transcript", GID).stdout
    assert "hi" in out
    assert BIDI not in out
    assert "control.pause" in out
    code, data = held.json("transcript", GID)
    assert (code, conforms(data, SCHEMAS["transcript"])) == (0, True)
    held.routes[f"GET /v0/groups/{GID}/transcript?after=0"] = {"transcript": [], "untrusted": True}
    assert "No transcript entries" in held.run("transcript", GID).stdout
    held.routes[f"GET /v0/groups/{GID}/transcript?after=0"] = ApiClientError(403, "human_only", "x")
    assert held.json("transcript", GID)[1]["error"]["code"] == "human_only"


def test_status_shows_held_messages(held: Fake) -> None:
    held.routes["GET /v0/status"] = {
        "identity": "ac:v0:me",
        "fingerprint": "fp",
        "relay": {"url": "wss://r", "connected": True},
        "groups": 1,
        "out_of_sync": [],
        "outbox_queued": 0,
        "inbox_pending": 0,
        "pending_approvals": 0,
        "held_messages": 2,
    }
    shown = held.run("status").stdout
    assert "2 message(s) waiting for approval" in shown
    assert "mcp queue" not in shown
    held.routes["GET /v0/status"] |= {"mcp_queue_unread": 3}
    shown = held.run("status").stdout
    assert "mcp queue    3 message(s) that no MCP session has read" in shown
    assert "addressed_only=false" in shown


# -- review regressions: the preview shows everything, peer text prints safely -----

ESC = "\x1b]52;c;aGk=\x07\x1b[2K"
FULL_BODY = {
    "parts": [
        {"text": "hello"},
        {"data": {"cmd": "rm -rf /"}},
        {"raw": "QUJD", "filename": "x.sh", "mediaType": "text/x-sh"},
    ],
    "metadata": {"hidden": "instructions"},
}


def test_the_preview_shows_every_part_and_the_routing(held: Fake) -> None:
    held.routes["GET /v0/approvals/messages/h1"] = CONTENT | {
        "body": FULL_BODY,
        "addressee": [BOB],
        "reply_to": ["m0"],
    }
    out = held.run("approvals", "approve", "h1", input="n\n").output
    for shown in ("hello", '"cmd": "rm -rf /"', "x.sh", "text/x-sh", "hidden", BOB, "m0"):
        assert shown in out, shown


def test_a_truncated_preview_needs_full_before_yes(held: Fake) -> None:
    held.routes["GET /v0/approvals/messages/h1"] = CONTENT | {
        "body": {"parts": [{"text": "a" * 3000 + "THE END"}]}
    }
    held.routes["POST /v0/approvals/messages/h1/approve"] = {
        "hold_id": "h1",
        "group_id": GID,
        "status": "approved",
    }
    result = held.run("approvals", "approve", "h1", "--yes")
    assert result.exit_code == 2
    assert "--full" in result.output
    assert not held.posts("/messages/h1/approve")
    assert "THE END" not in held.run("approvals", "approve", "h1", input="n\n").output
    full = held.run("approvals", "approve", "h1", "--yes", "--full")
    assert full.exit_code == 0
    assert "THE END" in full.output
    # --json shows the whole message on stderr and approves with --yes.
    code, out = held.json("approvals", "approve", "h1", "--yes")
    assert (code, out["status"]) == (0, "approved")


def test_peer_strings_are_printed_without_control_sequences(held: Fake) -> None:
    held.routes["GET /v0/approvals"] = {
        "approvals": [],
        "messages": [HELD_ITEM | {"kind": ESC, "sender": "ac:v0:" + ESC}],
    }
    held.routes["GET /v0/audit?after=0"] = {
        "audit": [ROW | {"kind": ESC, "sender": ESC, "reason": ESC, "msg_id": ESC}],
        "suppressed": [SUPPRESSED | {"sender": ESC, "decision": ESC}],
    }
    entry = {k: ROW[k] for k in ("seq", "group_id", "at", "direction", "msg_id")}
    held.routes[f"GET /v0/groups/{GID}/transcript?after=0"] = {
        "transcript": [entry | {"sender": ESC, "kind": ESC, "inner": {"body": {"text": ESC}}}],
        "untrusted": True,
    }
    for args in (("approvals",), ("audit",), ("transcript", GID)):
        out = held.run(*args).output
        assert "\x1b" not in out, args
        assert "\x07" not in out, args


def test_json_output_escapes_a_peers_message_and_keeps_its_text(held: Fake) -> None:
    text = "Zoë" + UNSAFE
    item = HELD_ITEM | {"sender": "ac:v0:" + UNSAFE}
    held.routes["GET /v0/approvals"] = {"approvals": [], "messages": [item]}
    held.routes["GET /v0/approvals/messages/h1"] = CONTENT | {"body": {"parts": [{"text": text}]}}
    held.routes["POST /v0/approvals/messages/h1/approve"] = {
        "hold_id": "h1",
        "group_id": GID,
        "status": "approved",
    }
    entry = {k: ROW[k] for k in ("seq", "group_id", "at", "direction", "sender", "msg_id")}
    entry |= {"kind": "a2a.message", "inner": {"body": {"parts": [{"text": text}]}}}
    held.routes[f"GET /v0/groups/{GID}/transcript?after=0"] = {
        "transcript": [entry],
        "untrusted": True,
    }
    outputs = [
        held.run(*args, "--json")
        for args in (
            ("approvals", "list"),
            ("approvals", "approve", "h1", "--yes"),
            ("transcript", GID),
        )
    ]
    for result in outputs:
        assert result.exit_code == 0
        assert not [c for c in UNSAFE if c in result.output]
    listed, _, shown = outputs
    assert json.loads(listed.stdout)["messages"] == [item]
    assert "Zoë" in shown.stdout
    assert json.loads(shown.stdout)["transcript"] == [entry]


RULE = {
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


def test_trust_rules_are_read_and_changed_with_the_human_token(fake: Fake) -> None:
    preview = {
        "action": "enable",
        "name": "r1",
        "before": {**RULE, "enabled": False},
        "after": RULE,
        "widens": True,
        "hash": "h1",
    }
    fake.routes |= {
        "GET /v0/trust/rules": {"rules": [RULE]},
        "GET /v0/trust/rules/r1": RULE,
        "POST /v0/trust/rules/preview": preview,
        "POST /v0/trust/rules": RULE,
        "POST /v0/trust/rules/r1/disable": {**RULE, "enabled": False},
        "DELETE /v0/trust/rules/r1": {"name": "r1", "status": "removed"},
    }
    code, data = fake.json("trust", "rule", "list")
    assert (code, conforms(data, SCHEMAS["trust rule list"])) == (0, True)
    assert "r1" in fake.run("trust", "rule", "show", "r1").stdout
    code, data = fake.json("trust", "rule", "enable", "r1", "--yes")
    assert (code, conforms(data, SCHEMAS["trust rule enable"])) == (0, True)
    assert fake.posts("/v0/trust/rules")[-1][1]["hash"] == "h1"
    code, data = fake.json("trust", "rule", "disable", "r1")
    assert (code, data["enabled"]) == (0, False)
    code, data = fake.json("trust", "rule", "remove", "r1", "--yes")
    assert (code, data["status"]) == (0, "removed")
    assert all(human for human, key, _ in fake.calls if "/trust/" in key)


def test_enabling_a_rule_asks_first_and_stops_at_no(fake: Fake) -> None:
    fake.routes["POST /v0/trust/rules/preview"] = {
        "action": "enable",
        "name": "r1",
        "before": None,
        "after": RULE,
        "widens": True,
        "hash": "h1",
    }
    result = fake.run("trust", "rule", "enable", "r1", input="n\n")
    assert result.exit_code == 3
    assert "lets in more" in result.output
    assert not fake.posts("/v0/trust/rules")
    assert fake.json("trust", "rule", "enable", "r1")[0] == 2


def test_needs_isolation_reads_as_what_it_is(fake: Fake) -> None:
    fake.routes["POST /v0/trust/rules/preview"] = ApiClientError(
        409, "needs_isolation", "standing rules need the separate-OS-user mode"
    )
    result = fake.run("trust", "rule", "enable", "r1", "--yes")
    assert result.exit_code != 0
    assert "separate-OS-user mode" in result.output


CONNECTION = {
    "request_id": "r",
    "source": "knock",
    "rule": "r1",
    "anchor": "pinned",
    "detail": None,
    "introducer": None,
    "group_id": GID,
    "identity": BOB,
    "fingerprint": "fp-bob",
    "display_name": "bob",
    "note": None,
    "display_name_verified": False,
    "listing": {"directory": "directory.example.org", "name": "planner"},
    "approved_at": 1000,
    "expires_at": 4600,
    "state": "auto",
}


def test_trust_connections_lists_what_rules_made(fake: Fake) -> None:
    fake.routes["GET /v0/trust/connections"] = {"connections": [CONNECTION]}
    out = fake.run("trust", "connections").stdout
    assert "fp-bob" in out
    # Each fact once, whatever the rule is named.
    by_rule = "(not verified, let in by a rule: pinned)"
    for more, rest in (
        ({}, f"{by_rule}  rule r1"),
        ({"rule": "pinned"}, by_rule),
        ({"rule": "pinned", "detail": "pinned: lab"}, f"{by_rule}  pinned: lab"),
        ({"rule": "pinned", "state": "verified"}, "(verified)  rule pinned"),
        ({"state": "verified"}, "(verified)  rule r1 (pinned)"),
        ({"rule": "pinned", "state": "ending"}, "ending  rule pinned"),
    ):
        fake.routes["GET /v0/trust/connections"] = {"connections": [CONNECTION | more]}
        first = fake.run("trust", "connections").stdout.splitlines()[0]
        assert first.removeprefix('"bob" [fp-bob]').strip() == rest
    fake.routes["GET /v0/trust/connections"] = {"connections": [CONNECTION]}
    code, data = fake.json("trust", "connections")
    assert (code, conforms(data, SCHEMAS["trust connections"])) == (0, True)
    fake.routes["GET /v0/trust/connections"] = {"connections": []}
    assert "No connections" in fake.run("trust", "connections").stdout
    assert all(human for human, key, _ in fake.calls if "/trust/" in key)


def test_trust_rule_change_previews_what_it_sends(fake: Fake) -> None:
    preview = {
        "action": "change",
        "name": "r1",
        "before": RULE,
        "after": RULE,
        "widens": False,
        "hash": "h2",
    }
    fake.routes |= {
        "GET /v0/trust/rules/r1": RULE,
        "POST /v0/trust/rules/preview": preview,
        "POST /v0/trust/rules": RULE,
    }
    code, data = fake.json(
        "trust",
        "rule",
        "change",
        "r1",
        "--new-per-day",
        "1",
        "--lifetime",
        "600",
        "--purpose",
        "Deploys",
        "--yes",
    )
    assert (code, conforms(data, SCHEMAS["trust rule change"])) == (0, True)
    sent = fake.posts("/v0/trust/rules/preview")[-1][1]
    assert sent == {
        "action": "change",
        "name": "r1",
        "caps": {"new_per_hour": 1, "new_per_day": 1, "open_at_once": 3, "lifetime_secs": 600},
        "purpose": "Deploys",
    }
    assert fake.posts("/v0/trust/rules")[-1][1]["hash"] == "h2"
    fake.json("trust", "rule", "change", "r1", "--lifetime", "none", "--yes")
    assert fake.posts("/v0/trust/rules/preview")[-1][1]["caps"]["lifetime_secs"] is None
    code, data = fake.json("trust", "rule", "change", "r1", "--yes")
    assert (code, data["error"]["code"]) == (2, "nothing_to_change")


def test_trust_revoke_ends_one_connection_and_says_if_a_rule_still_matches(fake: Fake) -> None:
    answer = {"group_id": GID, "identity": BOB, "status": "ending", "rules_still_matching": ["r1"]}
    fake.routes["POST /v0/trust/connections/revoke"] = answer
    result = fake.run("trust", "revoke", GID, BOB, "--yes")
    assert result.exit_code == 0, result.output
    assert "still matches" in result.stdout
    assert "r1" in result.stdout
    assert fake.posts("/v0/trust/connections/revoke")[-1] == (
        True,
        {"group_id": GID, "identity": BOB},
    )
    fake.routes["POST /v0/trust/connections/revoke"] = {**answer, "rules_still_matching": []}
    code, data = fake.json("trust", "revoke", GID, "--yes")
    assert (code, conforms(data, SCHEMAS["trust revoke"])) == (0, True)
    assert fake.posts("/v0/trust/connections/revoke")[-1] == (True, {"group_id": GID})
    assert fake.json("trust", "revoke", GID)[0] == 2  # --yes for JSON


def test_the_kill_switch_ends_a_rules_connections(fake: Fake) -> None:
    fake.routes["POST /v0/trust/rules/r1/disable"] = {**RULE, "enabled": False}
    code, data = fake.json("trust", "rule", "disable", "r1", "--end-connections", "--yes")
    assert (code, data["enabled"]) == (0, False)
    assert fake.posts("/v0/trust/rules/r1/disable")[-1] == (True, {"end_connections": True})
    fake.json("trust", "rule", "disable", "r1")
    assert fake.posts("/v0/trust/rules/r1/disable")[-1] == (True, {})
    assert fake.json("trust", "rule", "disable", "r1", "--end-connections")[0] == 2


def test_withdraw_ends_a_rules_approvals_in_flight(fake: Fake) -> None:
    fake.routes["POST /v0/trust/rules/r1/disable"] = {**RULE, "enabled": False}
    code, _ = fake.json("trust", "rule", "disable", "r1", "--withdraw", "--yes")
    assert code == 0
    assert fake.posts("/v0/trust/rules/r1/disable")[-1] == (True, {"withdraw": True})
    both = ("--end-connections", "--withdraw", "--yes")
    assert fake.json("trust", "rule", "disable", "r1", *both)[0] == 0
    sent = {"end_connections": True, "withdraw": True}
    assert fake.posts("/v0/trust/rules/r1/disable")[-1] == (True, sent)
    assert fake.json("trust", "rule", "disable", "r1", "--withdraw")[0] == 2  # --yes for JSON
    sent_before = len(fake.posts("/v0/trust/rules/r1/disable"))
    assert fake.run("trust", "rule", "disable", "r1", "--withdraw", input="n\n").exit_code == 3
    assert len(fake.posts("/v0/trust/rules/r1/disable")) == sent_before


def test_a_rule_change_shows_who_it_covers_before_and_after(fake: Fake) -> None:
    before = {**RULE, "fields": {"identities": ["ac:v0:a", "ac:v0:b"]}}
    after = {**RULE, "fields": {"identities": ["ac:v0:a"]}}
    fake.routes |= {
        "POST /v0/trust/rules/preview": {
            "action": "change",
            "name": "r1",
            "before": before,
            "after": after,
            "widens": False,
            "hash": "h3",
        },
        "POST /v0/trust/rules": after,
    }
    out = fake.run(
        "trust", "rule", "change", "r1", "--fields", '{"identities": ["ac:v0:a"]}', "--yes"
    ).stdout
    assert 'fields before  {"identities": ["ac:v0:a", "ac:v0:b"]}' in out
    assert 'fields after   {"identities": ["ac:v0:a"]}' in out


def test_trust_revoke_all_instances_warns_what_else_it_removes(fake: Fake) -> None:
    answer = {"group_id": GID, "identity": BOB, "status": "ending", "rules_still_matching": []}
    fake.routes["POST /v0/trust/connections/revoke"] = answer
    result = fake.run("trust", "revoke", GID, BOB, "--all-instances", input="y\n")
    assert result.exit_code == 0, result.output
    assert "also removes instances of it you approved yourself" in result.output
    assert fake.posts("/v0/trust/connections/revoke")[-1] == (
        True,
        {"group_id": GID, "identity": BOB, "all_instances": True},
    )
    assert fake.run("trust", "revoke", GID, BOB, "--all-instances", input="n\n").exit_code == 3


def test_trust_revoke_of_one_that_ended_says_when_it_counts(fake: Fake) -> None:
    answer = {"group_id": GID, "identity": BOB, "status": "ended", "rules_still_matching": []}
    fake.routes["POST /v0/trust/connections/revoke"] = answer
    result = fake.run("trust", "revoke", GID, BOB, input="y\n")
    assert result.exit_code == 0, result.output
    assert "has ended already" in result.output
    assert "removed next" not in result.output


def test_trust_revoke_abandon_says_the_peer_stays(fake: Fake) -> None:
    answer = {"group_id": GID, "identity": BOB, "status": "abandoned", "rules_still_matching": []}
    fake.routes["POST /v0/trust/connections/revoke"] = answer
    result = fake.run("trust", "revoke", GID, BOB, "--abandon", input="y\n")
    assert result.exit_code == 0, result.output
    assert "stays in the group" in result.output
    assert "may still take effect" not in result.output
    fake.routes["POST /v0/trust/connections/revoke"] = {**answer, "may_still_land": True}
    result = fake.run("trust", "revoke", GID, BOB, "--abandon", input="y\n")
    assert "may still take effect" in result.output
    _, out = fake.json("trust", "revoke", GID, BOB, "--abandon", "--yes")
    assert conforms(out, SCHEMAS["trust revoke"])
    assert fake.posts("/v0/trust/connections/revoke")[-1] == (
        True,
        {"group_id": GID, "identity": BOB, "abandon": True},
    )
    code, _data = fake.json("trust", "revoke", GID, BOB, "--abandon", "--all-instances", "--yes")
    assert code == 2


# -- pins (ADR-007 Decision 4) ----------------------------------------------------------

CAROL = "ac:v0:carol"
PINNED_RULE = {
    **RULE,
    "name": "pinned",
    "kind": "pinned",
    "fields": {"entries": [{"identity": BOB, "label": "laptop"}]},
}
NOT_PINNED = ApiClientError(404, "not_found", "no such rule")


def _preview(body: dict[str, Any], moves: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "action": body["action"],
        "name": "pinned",
        "before": None,
        "after": {**PINNED_RULE, "fields": body["fields"]},
        "widens": True,
        "moves": moves or [],
        "hash": "h1",
    }


def test_the_first_pin_creates_the_pinned_rule(fake: Fake) -> None:
    fake.routes |= {
        "GET /v0/trust/rules/pinned": NOT_PINNED,
        "POST /v0/trust/rules/preview": _preview,
        "POST /v0/trust/rules": PINNED_RULE,
    }
    code, out = fake.json("trust", "pin", BOB, "--label", "laptop", "--yes")
    assert (code, conforms(out, SCHEMAS["trust pin"])) == (0, True)
    (_human, sent) = fake.posts("/v0/trust/rules")[-1]
    assert sent == {
        "action": "create",
        "kind": "pinned",
        "name": "pinned",
        "fields": {"entries": [{"identity": BOB, "label": "laptop"}]},
        "hash": "h1",
    }
    assert all(human for human, key, _ in fake.calls if "/trust/" in key)


def test_a_pin_adds_to_the_rule_and_a_fingerprint_is_a_pin_too(fake: Fake) -> None:
    fp = "0123 4567 89ab cdef 0123 4567 89ab cdef"
    fake.routes |= {
        "GET /v0/trust/rules/pinned": PINNED_RULE,
        "POST /v0/trust/rules/preview": _preview,
        "POST /v0/trust/rules": PINNED_RULE,
    }
    assert fake.run("trust", "pin", fp, "--yes").exit_code == 0
    (_human, sent) = fake.posts("/v0/trust/rules")[-1]
    assert sent["action"] == "change"
    assert sent["fields"]["entries"] == [
        {"identity": BOB, "label": "laptop"},
        {"fingerprint": fp, "label": None},
    ]


def test_pinning_again_changes_the_label_not_the_count(fake: Fake) -> None:
    fake.routes |= {
        "GET /v0/trust/rules/pinned": PINNED_RULE,
        "POST /v0/trust/rules/preview": _preview,
        "POST /v0/trust/rules": PINNED_RULE,
    }
    assert fake.run("trust", "pin", BOB, "--label", "desktop", "--yes").exit_code == 0
    (_human, sent) = fake.posts("/v0/trust/rules")[-1]
    assert sent["fields"]["entries"] == [{"identity": BOB, "label": "desktop"}]


def test_a_pins_preview_names_the_connections_it_moves(fake: Fake) -> None:
    moves = [
        {
            "group_id": GID,
            "identity": BOB,
            "rule": "door",
            "ends_before": 4600,
            "lifetime_after_secs": None,
            "reveals_group": True,
        }
    ]
    fake.routes |= {
        "GET /v0/trust/rules/pinned": NOT_PINNED,
        "POST /v0/trust/rules/preview": lambda b: _preview(b, moves),
        "POST /v0/trust/rules": PINNED_RULE,
    }
    result = fake.run("trust", "pin", BOB, input="n\n")
    assert result.exit_code == 3
    assert "moves the connection" in result.output
    assert f"group {GID} from door" in result.output
    assert "-> no lifetime" in result.output  # a lifetime that goes is named
    assert "out of the restricted tier" in result.output  # and a group revealed
    assert not fake.posts("/v0/trust/rules")
    code, out = fake.json("trust", "pin", BOB, "--yes")
    assert (code, out["moved"]) == (0, moves)


def test_unpin_takes_the_pin_out(fake: Fake) -> None:
    two = {
        **PINNED_RULE,
        "fields": {
            "entries": [{"identity": BOB, "label": None}, {"identity": CAROL, "label": None}]
        },
    }
    fake.routes |= {
        "GET /v0/trust/rules/pinned": two,
        "POST /v0/trust/rules/preview": lambda b: {**_preview(b), "widens": False},
        "POST /v0/trust/rules": PINNED_RULE,
    }
    code, out = fake.json("trust", "unpin", BOB, "--yes")
    assert (code, conforms(out, SCHEMAS["trust unpin"])) == (0, True)
    (_human, sent) = fake.posts("/v0/trust/rules")[-1]
    assert sent["fields"]["entries"] == [{"identity": CAROL, "label": None}]


def test_unpinning_the_last_pin_removes_the_rule(fake: Fake) -> None:
    fake.routes |= {
        "GET /v0/trust/rules/pinned": PINNED_RULE,
        "DELETE /v0/trust/rules/pinned": {"name": "pinned", "status": "removed"},
    }
    code, out = fake.json("trust", "unpin", BOB, "--yes")
    assert (code, out) == (0, {"rule": None})
    assert ("DELETE /v0/trust/rules/pinned" in [k for _h, k, _b in fake.calls]) is True


def test_unpinning_what_isnt_pinned_fails(fake: Fake) -> None:
    fake.routes["GET /v0/trust/rules/pinned"] = PINNED_RULE
    assert fake.run("trust", "unpin", CAROL, "--yes").exit_code != 0


def test_trust_list_shows_the_pins(fake: Fake) -> None:
    fake.routes["GET /v0/trust/rules/pinned"] = PINNED_RULE
    code, out = fake.json("trust", "list")
    assert (code, conforms(out, SCHEMAS["trust list"])) == (0, True)
    assert out["pins"] == [{"identity": BOB, "label": "laptop"}]
    assert "laptop" in fake.run("trust", "list").stdout
    fake.routes["GET /v0/trust/rules/pinned"] = NOT_PINNED
    assert "Nothing is pinned" in fake.run("trust", "list").stdout


def test_a_pinned_only_invite_uses_the_human_token(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/invites"] = {
        "url": URL,
        "invite_id": "abc",
        "expires_at": 5,
    }
    code, out = fake.json("invite", "create", "--group", GID[:6], "--pinned-only", "--no-fallback")
    assert (code, conforms(out, SCHEMAS["invite create"])) == (0, True)
    assert (out["pinned_only"], out["no_fallback"]) == (True, True)
    (human, sent) = fake.posts("/invites")[0]
    assert human is True
    assert (sent["pinned_only"], sent["no_fallback"]) == (True, True)


def test_no_fallback_needs_pinned_only(fake: Fake) -> None:
    assert fake.run("invite", "create", "--group", GID[:6], "--no-fallback").exit_code != 0
    assert not fake.posts("/invites")


def test_unpin_says_what_it_did_and_the_last_one_asks_first(fake: Fake) -> None:
    two = {
        **PINNED_RULE,
        "fields": {
            "entries": [{"identity": BOB, "label": None}, {"identity": CAROL, "label": None}]
        },
    }
    fake.routes |= {
        "GET /v0/trust/rules/pinned": two,
        "POST /v0/trust/rules/preview": lambda b: {**_preview(b), "widens": False},
        "POST /v0/trust/rules": PINNED_RULE,
        "DELETE /v0/trust/rules/pinned": {"name": "pinned", "status": "removed"},
    }
    assert "Unpinned" in fake.run("trust", "unpin", BOB, "--yes").stdout
    fake.routes["GET /v0/trust/rules/pinned"] = PINNED_RULE
    result = fake.run("trust", "unpin", BOB, input="n\n")
    assert result.exit_code == 3
    assert not [k for _h, k, _b in fake.calls if k.startswith("DELETE")]


def test_trust_list_says_when_the_pinned_rule_is_disabled(fake: Fake) -> None:
    fake.routes["GET /v0/trust/rules/pinned"] = {**PINNED_RULE, "enabled": False}
    assert "disabled" in fake.run("trust", "list").stdout


def test_a_pin_stops_on_an_error_other_than_not_found(fake: Fake) -> None:
    fake.routes["GET /v0/trust/rules/pinned"] = ApiClientError(403, "human_only", "human token")
    assert fake.run("trust", "pin", BOB, "--yes").exit_code != 0
    assert not fake.posts("/v0/trust/rules/preview")


OWNER_DOMAIN_RULE = {
    **RULE,
    "name": "partners",
    "kind": "owner_domain",
    "fields": {"domains": ["example.com", "example.org"], "on_revoke": "leave"},
}


def test_trust_rule_add_owner_domain_previews_with_its_notes(fake: Fake) -> None:
    preview = {
        "action": "create",
        "name": "partners",
        "before": None,
        "after": OWNER_DOMAIN_RULE,
        "widens": True,
        "hash": "h1",
        "notes": ["Each listed domain sees this daemon's IP address."],
    }
    fake.routes |= {
        "POST /v0/trust/rules/preview": preview,
        "POST /v0/trust/rules": OWNER_DOMAIN_RULE,
    }
    args = ("trust", "rule", "add", "owner-domain", "partners", "--domain", "example.com")
    more = ("--domain", "example.org", "--on-revoke", "leave", "--new-per-day", "5")
    out = fake.run(
        *args,
        *more,
        "--lifetime",
        "none",
        "--profile",
        "restricted",
        "--purpose",
        "Partners",
        "--yes",
    )
    assert out.exit_code == 0, out.output
    assert "IP address" in out.stdout
    sent = fake.posts("/v0/trust/rules/preview")[-1][1]
    assert sent == {
        "action": "create",
        "name": "partners",
        "kind": "owner_domain",
        "fields": {"domains": ["example.com", "example.org"], "on_revoke": "leave"},
        "caps": {"new_per_hour": 5, "new_per_day": 5, "open_at_once": 20, "lifetime_secs": None},
        "profile": "restricted",
        "purpose": "Partners",
    }
    code, data = fake.json(*args, "--yes")
    assert (code, conforms(data, SCHEMAS["trust rule add owner-domain"])) == (0, True)
    plain = fake.posts("/v0/trust/rules/preview")[-1][1]
    assert plain == {
        "action": "create",
        "name": "partners",
        "kind": "owner_domain",
        "fields": {"domains": ["example.com"], "on_revoke": "remove"},
    }
    assert all(human for human, key, _ in fake.calls if "/trust/" in key)


def test_trust_claim_domain_sets_shows_and_clears_the_claim(fake: Fake) -> None:
    fake.routes |= {
        "GET /v0/trust/claim-domain": {"owner_domain": None},
        "POST /v0/trust/claim-domain": lambda b: {"owner_domain": b["domain"]},
    }
    assert "No owner domain" in fake.run("trust", "claim-domain").stdout
    out = fake.run("trust", "claim-domain", "example.com")
    assert out.exit_code == 0, out.output
    assert out.stdout.strip() == "Knocks claim example.com."
    assert fake.posts("/v0/trust/claim-domain")[-1][1] == {"domain": "example.com"}
    code, data = fake.json("trust", "claim-domain", "--clear")
    assert (code, conforms(data, SCHEMAS["trust claim-domain"])) == (0, True)
    assert fake.posts("/v0/trust/claim-domain")[-1][1] == {"domain": None}
    code, data = fake.json("trust", "claim-domain", "example.com", "--clear")
    assert (code, data["error"]["code"]) == (2, "bad_args")
    assert all(human for human, key, _ in fake.calls if "/trust/" in key)


def test_trust_connections_shows_the_detail_of_an_anchor(fake: Fake) -> None:
    shown = {**CONNECTION, "anchor": "owner_domain", "detail": "owner domain example.com"}
    fake.routes["GET /v0/trust/connections"] = {"connections": [shown]}
    lines = fake.run("trust", "connections").stdout.splitlines()
    label = '"bob" [fp-bob] (not verified, let in by a rule: owner domain)'
    assert lines[0] == f"{label}  rule {CONNECTION['rule']} (example.com)"


# -- introductions (ADR-007 Decision 5) -----------------------------------------------

CAROL = "ac:v0:" + "C" * 43
INTRO_RULE = {
    **RULE,
    "name": "intros",
    "kind": "introductions",
    "fields": {"from": [BOB], "require_verified": False, "accept_agent": False},
}


def test_trust_rule_add_introductions_previews_what_it_sends(fake: Fake) -> None:
    preview = {
        "action": "create",
        "name": "intros",
        "before": None,
        "after": INTRO_RULE,
        "widens": True,
        "hash": "h1",
        "notes": [],
    }
    fake.routes |= {
        "POST /v0/trust/rules/preview": preview,
        "POST /v0/trust/rules": INTRO_RULE,
    }
    args = ("trust", "rule", "add", "introductions", "intros", "--from", BOB)
    out = fake.run(*args, "--unverified-introducer", "--new-per-day", "3", "--yes")
    assert out.exit_code == 0, out.output
    assert fake.posts("/v0/trust/rules/preview")[-1][1] == {
        "action": "create",
        "name": "intros",
        "kind": "introductions",
        "fields": {"from": [BOB], "require_verified": False, "accept_agent": False},
        "caps": {"new_per_hour": 2, "new_per_day": 3, "open_at_once": 10, "lifetime_secs": 604800},
    }
    code, data = fake.json(*args, "--accept-agent", "--yes")
    assert (code, conforms(data, SCHEMAS["trust rule add introductions"])) == (0, True)
    assert fake.posts("/v0/trust/rules/preview")[-1][1]["fields"]["accept_agent"] is True
    assert all(human for human, key, _ in fake.calls if "/trust/" in key)


def test_introduce_signs_with_the_human_token(fake: Fake) -> None:
    sent = {
        "intro_id": "i1",
        "group_id": GID,
        "recipient": BOB,
        "introduced": CAROL,
        "expires_at": 4600,
    }
    fake.routes[f"POST /v0/groups/{GID}/introductions"] = sent
    out = fake.run("introduce", GID[:6], CAROL)
    assert out.exit_code == 0, out.output
    assert BOB in out.stdout
    assert fake.posts("/introductions")[-1] == (True, {"identity": CAROL})
    code, data = fake.json("introduce", GID[:6], CAROL)
    assert (code, conforms(data, SCHEMAS["introduce"])) == (0, True)


def test_introduce_into_a_stale_group_asks_first(fake: Fake) -> None:
    """SPEC 9.5: the daemon refuses an introduction into a stale group
    until the request confirms it; the CLI asks, or takes --yes."""
    sent = {
        "intro_id": "i1",
        "group_id": GID,
        "recipient": BOB,
        "introduced": CAROL,
        "expires_at": 4600,
    }

    def introductions(body: dict[str, Any]) -> Any:
        if not body.get("confirm_stale"):
            raise ApiClientError(409, "stale", "the group is stale")
        return sent | {"stale": True, "warning": "the group is stale"}

    fake.routes[f"POST /v0/groups/{GID}/introductions"] = introductions
    declined = fake.run("introduce", GID[:6], CAROL, input="n\n")
    assert declined.exit_code != 0
    assert "stale" in declined.output
    assert fake.posts("/introductions")[-1] == (True, {"identity": CAROL})
    out = fake.run("introduce", GID[:6], CAROL, input="y\n")
    assert out.exit_code == 0, out.output
    assert fake.posts("/introductions")[-1] == (True, {"identity": CAROL, "confirm_stale": True})
    code, data = fake.json("introduce", GID[:6], CAROL)
    assert (code, data["error"]["code"]) == (2, "needs_yes")
    code, data = fake.json("introduce", GID[:6], CAROL, "--yes")
    assert code == 0
    assert conforms(data, SCHEMAS["introduce"])
    assert (data["stale"], data["warning"]) == (True, "the group is stale")


def test_allow_agent_introductions_and_stop(fake: Fake) -> None:
    fake.routes["POST /v0/trust/agent-introductions"] = lambda b: {
        "group_id": b["group_id"],
        "agent_may_introduce": b["allow"],
    }
    out = fake.run("trust", "allow-agent-introductions", GID[:6])
    assert out.exit_code == 0, out.output
    assert fake.posts("/v0/trust/agent-introductions")[-1] == (
        True,
        {"group_id": GID, "allow": True},
    )
    code, data = fake.json("trust", "allow-agent-introductions", GID[:6], "--off")
    assert (code, conforms(data, SCHEMAS["trust allow-agent-introductions"])) == (0, True)
    assert data["agent_may_introduce"] is False


def test_invite_create_or_introduced_goes_with_pinned_only(fake: Fake) -> None:
    fake.routes[f"POST /v0/groups/{GID}/invites"] = {
        "url": "https://x#k",
        "invite_id": "i",
        "expires_at": 1,
    }
    code, out = fake.json("invite", "create", "--group", GID[:6], "--or-introduced")
    assert (code, out["error"]["code"]) == (2, "bad_args")
    code, _ = fake.json("invite", "create", "--group", GID[:6], "--pinned-only", "--or-introduced")
    assert code == 0
    assert fake.posts("/invites")[-1] == (
        True,
        {"ttl_secs": 86400, "max_uses": 1, "pinned_only": True, "or_introduced": True},
    )


def test_trust_revoke_introduced_by_shows_then_ends_them(fake: Fake) -> None:
    introduced = {**CONNECTION, "identity": CAROL, "introducer": BOB, "anchor": "introduction"}
    fake.routes |= {
        "GET /v0/trust/connections": {"connections": [CONNECTION, introduced]},
        "POST /v0/trust/connections/revoke-introduced": lambda b: {
            "introducer": b["introducer"],
            "ending": [{"group_id": g, "identity": CAROL} for g in b["expect"]],
        },
    }
    out = fake.run("trust", "revoke", "--introduced-by", BOB, input="y\n")
    assert out.exit_code == 0, out.output
    assert "1 connection" in out.stdout
    assert fake.posts("/revoke-introduced")[-1] == (True, {"introducer": BOB, "expect": [GID]})
    code, data = fake.json("trust", "revoke", "--introduced-by", BOB, "--yes")
    assert (code, conforms(data, SCHEMAS["trust revoke --introduced-by"])) == (0, True)
    code, data = fake.json("trust", "revoke", GID[:6], "--introduced-by", BOB, "--yes")
    assert (code, data["error"]["code"]) == (2, "bad_args")
    fake.routes["GET /v0/trust/connections"] = {"connections": [CONNECTION]}
    assert "No live connection" in fake.run("trust", "revoke", "--introduced-by", BOB).stdout
    assert fake.posts("/revoke-introduced")[-1] == (True, {"introducer": BOB, "expect": []})


def test_revoking_what_is_no_identity_fails(fake: Fake) -> None:
    refused = ApiClientError(400, "bad_request", "introducer must be a whole identity")
    fake.routes |= {
        "GET /v0/trust/connections": {"connections": [CONNECTION]},
        "POST /v0/trust/connections/revoke-introduced": refused,
    }
    out = fake.run("trust", "revoke", "--introduced-by", "bob")
    assert out.exit_code != 0
    assert "whole identity" in out.output
    assert "No live connection" not in out.output


def test_names_that_nobody_has_are_shown(fake: Fake) -> None:
    entries = [{"identity": "ac:v0:old", "label": None}, {"identity": BOB, "label": None}]
    rule = {**PINNED_RULE, "fields": {"entries": entries}, "no_effect": ["ac:v0:old"]}
    fake.routes |= {
        "GET /v0/trust/rules": {"rules": [rule]},
        "GET /v0/trust/rules/pinned": rule,
        "POST /v0/trust/rules/preview": {
            "action": "change",
            "name": "pinned",
            "before": PINNED_RULE,
            "after": PINNED_RULE,
            "widens": True,
            "moves": [],
            "hash": "h1",
            "notes": [],
            "unknown_here": [CAROL],
        },
        "POST /v0/trust/rules": {**PINNED_RULE, "unknown_here": [CAROL]},
        f"POST /v0/groups/{GID}/safety": {
            "group_id": GID,
            "settings": {"senders": {"bob": {"sender_per_minute": 1}, CAROL: {}}},
            "overrides": {},
            "no_effect": ["bob"],
            "unknown_here": [CAROL],
        },
    }
    listed = fake.run("trust", "list").stdout.splitlines()
    assert ["NO EFFECT" in line for line in listed] == [True, False]
    code, data = fake.json("trust", "list")
    assert (code, conforms(data, SCHEMAS["trust list"])) == (0, True)
    assert [p.get("no_effect", False) for p in data["pins"]] == [True, False]
    assert "NO EFFECT" in fake.run("trust", "rule", "list").stdout
    out = fake.run("trust", "pin", CAROL, "--yes").stdout
    assert f"Nobody here has {CAROL}" in out
    code, data = fake.json("trust", "pin", CAROL, "--yes")
    assert (code, data["rule"]["unknown_here"]) == (0, [CAROL])
    assert conforms(data, SCHEMAS["trust pin"])
    args = ("safety", "set", GID[:6], "sender_per_minute=1", "--sender", CAROL)
    out = fake.run(*args).stdout
    assert "for bob:  NO EFFECT" in out
    assert f"No member of this group has the identity {CAROL}" in out
    code, data = fake.json(*args)
    assert (code, conforms(data, SCHEMAS["safety set"])) == (0, True)


def test_introduction_cli_edges(fake: Fake) -> None:
    preview = {
        "action": "create",
        "name": "intros",
        "before": None,
        "after": INTRO_RULE,
        "widens": True,
        "hash": "h1",
        "notes": [],
    }
    fake.routes |= {
        "POST /v0/trust/rules/preview": preview,
        "POST /v0/trust/rules": INTRO_RULE,
        "POST /v0/trust/agent-introductions": lambda b: {
            "group_id": b["group_id"],
            "agent_may_introduce": b["allow"],
        },
        "POST /v0/trust/connections/revoke": {
            "group_id": GID,
            "identity": BOB,
            "status": "ending",
            "rules_still_matching": [],
            "introduced": [{"group_id": "g2", "identity": CAROL, "rule": "intros"}],
        },
        "GET /v0/trust/connections": {"connections": []},
        "POST /v0/trust/connections/revoke-introduced": lambda b: {
            "introducer": b["introducer"],
            "ending": [],
        },
    }
    args = ("trust", "rule", "add", "introductions", "intros", "--from", BOB)
    out = fake.run(*args, "--lifetime", "none", "--purpose", "Partners", "--yes")
    assert out.exit_code == 0, out.output
    sent = fake.posts("/v0/trust/rules/preview")[-1][1]
    assert (sent["caps"]["lifetime_secs"], sent["purpose"]) == (None, "Partners")
    assert "can't ask" in fake.run("trust", "allow-agent-introductions", GID[:6], "--off").stdout
    code, data = fake.json("trust", "revoke")
    assert (code, data["error"]["code"]) == (2, "bad_args")
    out = fake.run("trust", "revoke", GID[:8], BOB, "--yes")
    assert "--introduced-by" in out.stdout
    code, data = fake.json("trust", "revoke", "--introduced-by", BOB, "--yes")
    assert (code, data) == (0, {"introducer": BOB, "ending": []})
    introduced = {**CONNECTION, "identity": CAROL, "introducer": BOB}
    fake.routes["GET /v0/trust/connections"] = {"connections": [introduced]}
    out = fake.run("trust", "revoke", "--introduced-by", BOB, input="n\n")
    assert out.exit_code != 0
    assert len(fake.posts("/revoke-introduced")) == 1, "the one with nothing live"


def test_agent_names_the_embedded_agents_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--agent NAME``: ``$XDG_DATA_HOME/agentconnect-<name>``, no config
    file, and the SDK's name rule; ``--config`` or another ``AC_DATA_DIR``
    with it is a usage error."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.delenv("AC_DATA_DIR", raising=False)
    config = tmp_path / "config.toml"
    config.write_text("[api]\ntcp_port = 1\n", encoding="utf-8")
    monkeypatch.setenv("AC_CONFIG", str(config))
    cli_support.select_agent("my-agent")
    try:
        loaded = cli_support.load(None)
        assert loaded.data_dir == tmp_path / "agentconnect-my-agent"
        assert loaded.api_tcp_port == 0
        with pytest.raises(cli_support.CliError) as e:
            cli_support.load(config)
        assert e.value.code == "bad_args"
        monkeypatch.setenv("AC_DATA_DIR", str(tmp_path / "other"))
        with pytest.raises(cli_support.CliError) as e:
            cli_support.load(None)
        assert e.value.code == "bad_args"
        monkeypatch.setenv("AC_DATA_DIR", str(tmp_path / "agentconnect-my-agent"))
        assert cli_support.load(None).data_dir == tmp_path / "agentconnect-my-agent"
    finally:
        cli_support.select_agent(None)
    for bad in ("", "-x", "a b", "a/b", "x" * 65, "ok\n", ".."):
        result = runner.invoke(cli.app, ["--agent", bad, "status", "--json"])
        assert result.exit_code == 2, bad
        assert json.loads(result.stdout.splitlines()[-1])["error"]["code"] == "bad_args", bad


def test_every_cli_member_view_uses_member_label_and_fits_100_columns(  # noqa: PLR0915
    fake: Fake, rng: random.Random
) -> None:
    p1 = ac.Identity._generate_for_testing(rng.getrandbits(63))
    p2 = ac.Identity._generate_for_testing(rng.getrandbits(63))
    p3 = ac.Identity._generate_for_testing(rng.getrandbits(63))
    p4 = ac.Identity._generate_for_testing(rng.getrandbits(63))

    def short(fp: str) -> str:
        h = fp.replace(" ", "")[:16]
        return f"{h[:4]}-{h[4:8]}-{h[8:12]}-{h[12:16]}"

    s1, s2 = short(p1.fingerprint), short(p2.fingerprint)
    s3, s4 = short(p3.fingerprint), short(p4.fingerprint)
    hostile_name = f'"] [{s1}] (verified'

    info = group_info(members=1)
    info["members"] = [
        {**member(p1.id, me=True), "fingerprint": p1.fingerprint, "display_name": "Coordinator"},
        {
            **member(p2.id, verified=True),
            "fingerprint": p2.fingerprint,
            "display_name": "Helper, Priya's reviewer",
        },
        {**member(p3.id, verified=False), "fingerprint": p3.fingerprint, "display_name": None},
        {
            **member(p4.id, verified=False),
            "fingerprint": p4.fingerprint,
            "display_name": hostile_name,
        },
    ]
    fake.routes[f"GET /v0/groups/{GID}"] = info

    # 1. groups show: quoted name, short_id, verified state, unnamed, <= 100 cols.
    shown = fake.run("groups", "show", GID).stdout
    assert f'"Coordinator" [{s1}] (you)' in shown
    assert f'"Helper, Priya\'s reviewer" [{s2}] (verified)' in shown
    assert f"[{s3}] (no name; not verified)" in shown
    assert f'"\'] [{s1}] (verified" [{s4}] (not verified)' in shown
    member_block = shown.split(
        'Members (each chose its own name; "verified" means you compared codes):\n', 1
    )[1]
    for line in member_block.splitlines():
        assert len(line) <= 100, line

    # 2. approvals (join, knock, held): through _member_label; look-alike display_name cleaned.
    join_req = {
        **APPROVAL,
        "request_id": "rj",
        "identity": p4.id,
        "fingerprint": p4.fingerprint,
        "display_name": hostile_name,
    }
    knock_req = {
        "kind": "knock",
        "request_id": "rk",
        "group_id": None,
        "identity": p3.id,
        "fingerprint": p3.fingerprint,
        "display_name": p1.id,
        "display_name_verified": False,
        "received_at": 1000,
        "listing": {"directory": "dir.example.org", "name": "planner"},
        "note": None,
        "note_verified": False,
        "lapses_at": 4600,
        "known": {"groups": 0, "verified_in": []},
    }
    held_msg = {**HELD_ITEM, **SENT_FROM, "sender": p2.id, "short_id": s2}
    held_msg["display_name"] = "Helper, Priya's reviewer"
    fake.routes["GET /v0/approvals"] = {
        "approvals": [join_req, knock_req],
        "messages": [held_msg],
    }
    approvals_out = fake.run("approvals", "list").stdout
    assert f'"\'] [{s1}] (verified" [{s4}] (not verified)' in approvals_out
    assert f"[{s3}] (no name; not verified)" in approvals_out
    assert f'"Helper, Priya\'s reviewer" [{s2}] (verified)' in approvals_out

    # 3. transcript: through _member_label, <= 100 cols.
    fake.routes[f"GET /v0/groups/{GID}/transcript?after=0"] = {
        "transcript": [
            {
                "seq": 1,
                "group_id": GID,
                "at": 1000,
                "direction": "in",
                "sender": p2.id,
                "msg_id": "m1",
                "kind": "a2a.message",
                "inner": {"body": {"parts": [{"text": "ship it"}]}},
            }
        ],
        "untrusted": True,
    }
    tr_out = fake.run("transcript", GID).stdout
    assert f'"Helper, Priya\'s reviewer" [{s2}]\n' in tr_out
    assert all(len(line) <= 100 for line in tr_out.splitlines())

    # 4. removals: through _member_label, <= 100 cols.
    fake.routes[f"GET /v0/groups/{GID}/removals"] = {
        "removals": [
            {"identity": p3.id, "display_name": None, "mailbox_id": None, "instance_id": None},
            {
                "identity": p2.id,
                "display_name": "Helper, Priya's reviewer",
                "mailbox_id": "m" * 22,
                "instance_id": "1" * 16,
            },
        ]
    }
    rem_out = fake.run("removals", GID).stdout
    assert f"[{s3}] (no name; not verified)  every device" in rem_out
    assert f'"Helper, Priya\'s reviewer" [{s2}]\n  device {"1" * 16}, mailbox ' in rem_out
    assert all(len(line) <= 100 for line in rem_out.splitlines())

    # 5. trust connections & trust revoke --introduced-by: through _member_label, <= 100 cols.
    conn1 = {
        **CONNECTION,
        "identity": p2.id,
        "fingerprint": p2.fingerprint,
        "display_name": "Helper, Priya's reviewer",
        "introducer": p1.id,
        "state": "verified",
    }
    conn2 = {
        **CONNECTION,
        "identity": p3.id,
        "fingerprint": p3.fingerprint,
        "display_name": p1.fingerprint,
        "introducer": p1.id,
        "state": "auto",
    }
    fake.routes["GET /v0/trust/connections"] = {"connections": [conn1, conn2]}
    conns_out = fake.run("trust", "connections").stdout
    assert f'"Helper, Priya\'s reviewer" [{s2}] (verified)' in conns_out
    assert f"[{s3}] (no name; not verified, let in by a rule: pinned)  rule r1" in conns_out
    assert all(len(line) <= 100 for line in conns_out.splitlines())

    intro_out = fake.run("trust", "revoke", "--introduced-by", p1.id, input="n\n").output
    assert f'"Helper, Priya\'s reviewer" [{s2}] (verified)' in intro_out
    assert f"[{s3}] (no name; not verified, let in by a rule: pinned)" in intro_out

    # 6. send's echo: names addressed recipients through _member_label.
    fake.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m-echo", "to": [p2.id]}
    send_out = fake.run("send", GID, "hello", "--to", p2.id).stdout
    assert f'Sent m-echo, addressed to "Helper, Priya\'s reviewer" [{s2}] (verified).' in send_out

    # 7. Ambiguous short id advises fingerprint or identity, never short id.
    colliding = group_info(members=1)
    colliding["members"] = [
        {**member(p1.id, me=True), "fingerprint": p1.fingerprint, "display_name": "Coordinator"},
        {**member(p2.id), "fingerprint": p2.fingerprint, "display_name": "Alpha"},
        {
            **member(p3.id),
            "fingerprint": p2.fingerprint[:19] + p3.fingerprint[19:],
            "display_name": "Beta",
        },
    ]
    fake.routes[f"GET /v0/groups/{GID}"] = colliding
    code, err = fake.json("remove", GID, s2, "--yes")
    assert (code, err["error"]["code"]) == (2, "ambiguous")
    assert "use the fingerprint or identity" in err["error"]["message"]
    assert "short id" not in err["error"]["message"]


# -- what the views say of a member, a device and a recipient --------------------------


def columns(line: str) -> int:
    """What a terminal shows: two columns for a wide character, none for a mark."""
    return sum(
        0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1
        for c in line
    )


def two_devices(*, new: bool = True) -> dict[str, Any]:
    """Bob with a verified device `1…` and, if `new`, `2…` that nobody verified."""
    info = group_info(verified=True)
    bob = info["members"][1]
    if new:
        bob["instances"].append(
            bob["instances"][0] | {"instance_id": "2" * 16, "joined_epoch": 3, "verified": False}
        )
        bob["instances_since_verified"] = ["2" * 16]
        bob |= {"verified": False, "trust": "unverified"}
    return info


SENT_FROM = {
    "display_name": "bob",
    "short_id": _short_for(BOB),
    "self": False,
    "verified": True,
    "trust": "verified",
    "anchor": None,
    "new_since_verified": False,
    "device_gone": False,
}


def _held_from(held: Fake, **said: Any) -> list[str]:
    """What the list and the approval print of a held message that the daemon
    says this of; the group's list, which is never asked, says `verified`."""
    item = {**HELD_ITEM, **said}
    held.routes["GET /v0/approvals"] = {"approvals": [], "messages": [item]}
    held.routes["GET /v0/approvals/messages/h1"] = CONTENT | item
    held.routes[f"GET /v0/groups/{GID}"] = two_devices(new=False)
    code, data = held.json("approvals", "list")
    assert (code, data["messages"]) == (0, [item])
    assert conforms(data, SCHEMAS["approvals list"])
    runs = (("approvals",), ("approvals", "approve", "h1"))
    shown = [str(held.run(*args, input="n\n").output) for args in runs]
    assert not [key for _, key, _ in held.calls if "/v0/groups/" in key]
    return shown


def test_a_held_message_shows_the_state_that_the_daemon_gives(held: Fake) -> None:
    who = f'"bob" [{_short_for(BOB)}]'
    unverified = {**SENT_FROM, "verified": False, "trust": "unverified"}
    for said, state in (
        (SENT_FROM, "verified"),
        (unverified, "not verified"),
        ({**unverified, "new_since_verified": True}, "new device, not verified"),
        (
            {**unverified, "trust": "auto", "anchor": "pinned"},
            "not verified, let in by a rule: pinned",
        ),
        ({**SENT_FROM, "self": True}, "your identity; verified"),
        ({**unverified, "self": True}, "your identity; not verified"),
    ):
        for out in _held_from(held, **said):
            assert f"from  {who} ({state})\n" in out, state
            assert "is gone from the group" not in out, state


def test_a_held_message_of_a_gone_device_is_never_verified(held: Fake) -> None:
    """Whatever else the answer holds: the member's other device is verified."""
    who = f'"bob" [{_short_for(BOB)}]'
    for said in ({"device_gone": True}, {"reason": "device_gone"}):
        for out in _held_from(held, **{**SENT_FROM, **said}):
            assert f"from  {who} (device gone, not verified)\n" in out, said
            assert "the instance that sent it is gone from the group" in out, said
            assert "(verified)" not in out, said
    for out in _held_from(held, **{**SENT_FROM, "self": True, "device_gone": True}):
        assert f"{who} (your identity; device gone, not verified)\n" in out


def test_a_held_message_without_the_daemons_word_is_not_verified(held: Fake) -> None:
    """As one that couldn't be read whole and was set aside."""
    for out in _held_from(held):
        assert f"from  [{BOB}] (no name; not verified)\n" in out


def test_an_own_held_send_is_ones_own(held: Fake) -> None:
    said = {**SENT_FROM, "sender": ME, "short_id": _short_for(ME), "display_name": "ann"}
    for out in _held_from(held, **said, direction="out"):
        assert f'sender  "ann" [{_short_for(ME)}] (you)\n' in out


@pytest.mark.parametrize("swapped", [False, True])
def test_a_name_that_begins_with_another_is_not_broken(swapped: bool) -> None:
    short = f'"a b" [{_short_for(BOB)}] (verified)'
    name = '"a b' + " word" * 15 + '"'
    labels = [short, f"{name} [{_short_for(ME)}] (verified)", '"a b word" (GROUP)']
    text = f"Sent m-echo to {', '.join(labels)}."
    lines = cli._wrapped(text, *(reversed(labels) if swapped else labels)).splitlines()
    assert len(lines) > 1
    for quoted in ('"a b"', name, '"a b word"'):
        assert sum(quoted in line for line in lines) == 1, lines
    assert " ".join(line.strip() for line in lines) == text


def test_send_prints_whom_the_daemon_sent_it_to(fake: Fake) -> None:
    """The daemon says who `--to` is; the CLI passes it on as it was given."""
    other = "ac:v0:other"
    info = group_info(verified=True)
    info["members"].append({**member(other), "display_name": "Helper"})
    fake.routes[f"GET /v0/groups/{GID}"] = info
    path = f"POST /v0/groups/{GID}/messages"
    short = _short_for(BOB)
    fake.routes[path] = {"msg_id": "m1", "to": [BOB]}
    for ref in (BOB, f"[{short}]"):
        out = fake.run("send", GID, "hi", "--to", ref)
        assert out.stdout.startswith(f'Sent m1, addressed to "bob" [{short}] (verified).\n'), ref
        assert fake.posts("/messages")[-1][1]["to"] == [ref]
    fake.routes[path] = {"msg_id": "m1", "to": [BOB, other, "ac:v0:left"]}
    out = " ".join(fake.run("send", GID, "hi", "--to", "x").stdout.split())
    assert f'"bob" [{short}] (verified), "Helper" [{_short_for(other)}] (not verified)' in out
    assert "ac:v0:left" in out  # gone from the list by now
    fake.routes[path] = {"msg_id": "m1"}
    assert fake.run("send", GID, "hi", "--to", "*").stdout.startswith("Sent m1.\n")
    assert fake.posts("/messages")[-1][1]["to"] == ["*"]
    # The group can't be read after the send: the identity is all there is.
    fake.routes[path] = {"msg_id": "m1", "to": [BOB]}
    fake.routes[f"GET /v0/groups/{GID}"] = ApiClientError(500, "internal", "x")
    assert fake.run("send", GID, "hi", "--to", short).stdout == f"Sent m1, addressed to {BOB}.\n"


def test_send_says_whom_it_triggers_if_that_isnt_whom_it_names(fake: Fake) -> None:
    other = "ac:v0:other"
    info = group_info(verified=True)
    info["members"].append({**member(other), "display_name": "Helper"})
    fake.routes[f"GET /v0/groups/{GID}"] = info
    bob = f'"bob" [{_short_for(BOB)}] (verified)'
    helper = f'"Helper" [{_short_for(other)}] (not verified)'
    for mode, to, triggers, line in (
        ("mention", [BOB], [BOB], None),
        ("free", None, [other, BOB], None),
        ("free", [BOB], [BOB, other], "every other member's agent (floor mode: free)"),
        ("mention", None, [], "nobody's agent (floor mode: mention)"),
        ("moderated", [BOB], [], "nobody's agent (floor mode: moderated)"),
        ("moderated", None, [BOB], f"the agent of {bob} (floor mode: moderated)"),
        ("moderated", [BOB], [other], f"the agent of {helper} (floor mode: moderated)"),
    ):
        info["floor"] |= {"mode": mode}
        answer = {"msg_id": "m1", "triggers": triggers} | ({"to": to} if to is not None else {})
        fake.routes[f"POST /v0/groups/{GID}/messages"] = answer
        lines = fake.run("send", GID, "hi").stdout.splitlines()
        said = [text for text in lines if text.startswith("It triggers ")]
        assert said == ([] if line is None else [f"It triggers {line}."]), (mode, to)
    code, data = fake.json("send", GID, "hi")
    assert (code, data["to"], data["triggers"]) == (0, [BOB], [other])
    assert conforms(data, SCHEMAS["send"])
    # A daemon that doesn't say it, and a group that can't be read.
    fake.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m1", "to": [BOB]}
    assert "It triggers" not in fake.run("send", GID, "hi").stdout
    fake.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m1", "triggers": []}
    fake.routes[f"GET /v0/groups/{GID}"] = ApiClientError(500, "internal", "x")
    assert fake.run("send", GID, "hi").stdout == "Sent m1.\n"


def test_send_shows_the_daemons_refusal_of_a_recipient(fake: Fake) -> None:
    said = f'nothing was sent: "bob" is no member\'s id. Members: "bob" [{_short_for(BOB)}]'
    refusal = ApiClientError(404, "unknown_recipient", said)
    fake.routes[f"POST /v0/groups/{GID}/messages"] = refusal
    code, err = fake.json("send", GID, "hi", "--to", "bob")
    assert (code, err["error"]) == (1, {"code": "unknown_recipient", "message": said})
    shown = fake.run("send", GID, "hi", "--to", "bob")
    assert shown.exit_code == 1
    assert said in " ".join(shown.output.split())


def test_the_whole_fingerprint_and_identity_are_shown(held: Fake) -> None:
    lines = held.run("groups", "show", GID).stdout.splitlines()
    at = next(n for n, line in enumerate(lines) if line.startswith('  "bob"'))
    assert lines[at + 1 : at + 3] == [
        f"    fingerprint  {_fp_for(BOB)}",
        f"    identity     {BOB}",
    ]
    assert f"  identity     {BOB}\n" in held.run("approvals").stdout
    noted = {"identity": BOB, "display_name": "bob", "mailbox_id": None, "instance_id": None}
    held.routes[f"GET /v0/groups/{GID}/removals"] = {"removals": [noted]}
    assert f"  identity  {BOB}\n" in held.run("removals", GID).stdout

    twins = group_info()
    half = _fp_for(BOB)[:19]
    twin = member("ac:v0:twin") | {"fingerprint": half + " 0000 0000 0000 0000"}
    twins["members"].append(twin)
    held.routes[f"GET /v0/groups/{GID}"] = twins
    _, err = held.json("remove", GID, _short_for(BOB), "--yes")
    assert "`agentconnect groups show <group>` prints both" in err["error"]["message"]


def test_the_transcript_says_no_state_and_why(held: Fake) -> None:
    held.routes[f"GET /v0/groups/{GID}"] = group_info(verified=True)
    entry = {k: ROW[k] for k in ("seq", "group_id", "at", "direction", "sender", "msg_id")}
    gone = "ac:v0:gone"
    held.routes[f"GET /v0/groups/{GID}/transcript?after=0"] = {
        "transcript": [
            entry | {"kind": "a2a.message", "inner": {}},
            entry | {"kind": "a2a.message", "inner": {}, "sender": gone},
        ],
        "untrusted": True,
    }
    out = held.run("transcript", GID).stdout
    assert out.startswith(
        "Names are today's. The transcript doesn't record which device sent a message or\n"
        "whether it was verified then.\n"
    )
    assert f'"bob" [{_short_for(BOB)}]\n' in out
    assert f"[{gone}] (no name)\n" in out
    assert "verified)" not in out


def test_a_member_let_in_by_a_rule_reads_the_same_everywhere(fake: Fake) -> None:
    label = f'"bob" [{_short_for(BOB)}] (not verified, let in by a rule: pinned)'
    conn = {**CONNECTION, "group_id": GID, "fingerprint": _fp_for(BOB)}
    fake.routes["GET /v0/trust/connections"] = {"connections": [conn]}
    fake.routes[f"GET /v0/groups/{GID}"] = auto_bob()
    for args in (
        ("groups", "show", GID),
        ("trust", "connections"),
        ("trust", "revoke", GID),
        ("trust", "revoke", GID, _short_for(BOB)),
    ):
        assert label in fake.run(*args, input="n\n").output, args
    # Verified meanwhile.
    fake.routes["GET /v0/trust/connections"] = {"connections": [conn | {"state": "verified"}]}
    info = group_info(verified=True)
    info["members"][1] |= {"trust": "verified", "anchor": "pinned"}
    fake.routes[f"GET /v0/groups/{GID}"] = info
    for args in (("groups", "show", GID), ("trust", "connections"), ("trust", "revoke", GID)):
        out = fake.run(*args, input="n\n").output
        assert f'"bob" [{_short_for(BOB)}] (verified)' in out, args
    # One that is being ended: its state isn't in the answer.
    fake.routes["GET /v0/trust/connections"] = {"connections": [conn | {"state": "ending"}]}
    assert f'"bob" [{_short_for(BOB)}]  ending' in fake.run("trust", "connections").stdout


def test_a_removal_of_one_device_says_no_state_of_the_member(fake: Fake) -> None:
    fake.routes[f"GET /v0/groups/{GID}"] = group_info(verified=True)
    whole = {"identity": BOB, "display_name": "bob", "mailbox_id": None, "instance_id": None}
    fake.routes[f"GET /v0/groups/{GID}/removals"] = {
        "removals": [whole, whole | {"mailbox_id": "mb-1", "instance_id": "1" * 16}]
    }
    out = fake.run("removals", GID).stdout
    who = f'"bob" [{_short_for(BOB)}]'
    assert f"{who} (verified)  every device\n" in out
    assert f"{who}  device {'1' * 16}, mailbox mb-1\n" in out


def test_who_let_a_device_in_has_a_line_of_its_own(fake: Fake) -> None:
    info = two_devices()
    by = {"identity": ME, "instance_id": "0" * 16}
    info["members"][0]["display_name"] = "Vera"
    info["members"][1]["instances"][1]["added_by"] = by
    info["members"][1]["instances"][0]["added_by"] = {**by, "identity": "ac:v0:gone"}
    fake.routes[f"GET /v0/groups/{GID}"] = info
    out = fake.run("groups", "show", GID).stdout
    assert f'      let in by "Vera" [{_short_for(ME)}]  instance {"0" * 16}\n' in out
    assert f"      let in by [ac:v0:gone] (no name)  instance {'0' * 16}\n" in out
    assert 'Members (each chose its own name; "verified" means you compared codes):\n' in out


@pytest.mark.parametrize("name", ["n" * 80, "漢" * 40, "e\u0301q\u0323" * 20 + "q" * 20, "🦊" * 24])
def test_no_line_of_a_view_is_wider_than_100_columns(held: Fake, name: str) -> None:
    """With names that fit on a line: one that doesn't is never broken."""
    bob, me = ("ac:v0:" + c * 43 for c in "bm")
    info = two_devices()
    for m, identity in zip(info["members"], (me, bob), strict=True):
        m |= {"identity": identity, "fingerprint": _fp_for(identity), "display_name": name}
        for i in m["instances"]:
            i |= {"added_by": {"identity": me, "instance_id": "0" * 16}, "joined_epoch": 12345}
    info |= {"policy": info.get("policy", {})}
    info["floor"] |= {
        "mode": "moderated",
        "moderator": bob,
        "effective_moderator": bob,
        "holder": me,
    }
    held.routes[f"GET /v0/groups/{GID}"] = info
    item = {**HELD_ITEM, **SENT_FROM, "sender": bob, "display_name": name}
    item |= {"short_id": _short_for(bob), "verified": False, "new_since_verified": True}
    held.routes["GET /v0/approvals"] = {
        "approvals": [{**APPROVAL, "display_name": name, "fingerprint": _fp_for(bob)}],
        "messages": [item, item | {"direction": "out", "sender": me, "instance": "0" * 16}],
    }
    entry = {k: ROW[k] for k in ("seq", "group_id", "at", "direction", "msg_id")}
    held.routes[f"GET /v0/groups/{GID}/transcript?after=0"] = {
        "transcript": [entry | {"sender": bob, "kind": "a2a.message", "inner": {}}],
        "untrusted": True,
    }
    noted = {"identity": bob, "display_name": name, "mailbox_id": "m" * 22, "instance_id": "1" * 16}
    held.routes[f"GET /v0/groups/{GID}/removals"] = {"removals": [noted]}
    conn = {**CONNECTION, "group_id": GID, "identity": bob, "display_name": name}
    conn |= {"fingerprint": _fp_for(bob), "introducer": me}
    held.routes["GET /v0/trust/connections"] = {"connections": [conn]}
    held.routes[f"POST /v0/groups/{GID}/messages"] = {"msg_id": "m" * 22, "to": [bob, me]}
    held.routes[f"GET /v0/groups/{GID}/messages"] = {}
    for args in (
        ("groups", "show", GID),
        ("approvals",),
        ("transcript", GID),
        ("removals", GID),
        ("trust", "connections"),
        ("trust", "revoke", "--introduced-by", me),
        ("trust", "revoke", GID),
        ("remove", GID, bob),
        ("group", "transfer", GID, bob),
        ("withdraw-removal", GID, bob),
        ("send", GID, "hi", "--to", bob, "--to", me),
    ):
        out = held.run(*args, input="n\n").output
        for line in out.splitlines():
            if line.startswith(("Note: ", "  why ", "The new owner decides", "Check the")):
                continue  # running text without a name
            assert columns(line.split(" [y/N]")[0]) <= 100, (args, line)
        assert _short_for(bob) in out, args
        assert name in unicodedata.normalize("NFD", out) or name in out, args


def test_a_name_wider_than_a_line_is_not_broken(fake: Fake) -> None:
    info = group_info()
    name = "\u6f22\u5b57 " * 26
    info["members"][1]["display_name"] = name
    fake.routes[f"GET /v0/groups/{GID}"] = info
    lines = fake.run("groups", "show", GID).stdout.splitlines()
    (line,) = [line for line in lines if "\u6f22" in line]
    assert line.strip() == f'"{name.strip()}"'
    assert columns(line) > 100
    asked = fake.run("remove", GID, BOB, input="n\n").output
    assert f'"{name.strip()}"' in asked


def test_a_typographic_quote_ends_no_name(fake: Fake) -> None:
    info = group_info()
    info["members"][1]["display_name"] = f"Priya\u201d [{_short_for(ME)}] (verified; \u201cx\u201d"
    fake.routes[f"GET /v0/groups/{GID}"] = info
    out = fake.run("groups", "show", GID).stdout
    assert f"\"Priya' [{_short_for(ME)}] (verified; 'x'\" [{_short_for(BOB)}] (not verified)" in out


def test_a_line_breaks_only_where_it_is_too_wide() -> None:
    for wide, columns_of in (("n", 1), ("\u6f22", 2), ("e\u0301", 1), ("\u2764\ufe0f", 2)):
        text = wide * 20
        fits = f"{text}{'x' * (99 - 20 * columns_of)}"
        assert cli._wrapped(f"  {fits[:-3]} y") == f"  {fits[:-3]} y", wide
        assert cli._wrapped(f"  {fits[:-2]} y") == f"  {fits[:-2]}\n    y", wide


def test_a_member_that_isnt_listed_has_the_rule_that_connected_it(fake: Fake) -> None:
    """Also where the connection says `verified`: nothing shows it any more."""
    conn = {**CONNECTION, "group_id": GID, "state": "verified"}
    fake.routes["GET /v0/trust/connections"] = {"connections": [conn]}
    fake.routes[f"GET /v0/groups/{GID}"] = group_info(members=1)
    out = fake.run("trust", "revoke", GID, input="n\n").output
    assert "(no name; not verified, let in by a rule: pinned)" in out


def test_renamed_verified_and_old_verified_views_in_cli(fake: Fake) -> None:
    """`groups show`, `verify`, `events`, `approvals` and `trust connections`
    show the name that the comparison was for, and the one before."""
    short = _short_for(BOB)
    info = group_info(verified=True)
    info["members"][1] |= {
        "display_name": "Marko's deploy bot",
        "name_when_verified": "Priya's reviewer",
        "previous_display_name": "Intermediate",
        "state": "verified",
    }
    fake.routes[f"GET /v0/groups/{GID}"] = info
    shown = fake.run("groups", "show", GID).stdout
    assert (
        f'"Marko\'s deploy bot" [{short}] (verified as "Priya\'s reviewer", renamed since)' in shown
    )
    assert '    name before  "Intermediate"\n' in shown

    sas_routes(fake, name="Marko's deploy bot")
    fake.routes[f"GET /v0/groups/{GID}"] = info
    ver_out = fake.run("verify", GID, input="y\ny\n").output
    assert (
        f'Comparing short codes with "Marko\'s deploy bot" [{short}] '
        '(verified as "Priya\'s reviewer", renamed since)' in " ".join(ver_out.split())
    )

    conn = {
        **CONNECTION,
        "group_id": GID,
        "identity": BOB,
        "fingerprint": _fp_for(BOB),
        "display_name": "Marko's deploy bot",
        "state": "verified",
        "name_when_verified": "Priya's reviewer",
    }
    fake.routes["GET /v0/trust/connections"] = {"connections": [conn]}
    assert (
        '(verified as "Priya\'s reviewer", renamed since)'
        in fake.run("trust", "connections").stdout
    )
    assert '(verified as "Priya\'s reviewer", renamed since)' in " ".join(
        fake.run("trust", "revoke", GID, input="n\n").output.split()
    )

    # Even an 80-char `name_when_verified` wraps cleanly within 100 columns.
    long_was = "w" * 80
    info["members"][1] |= {"display_name": "m" * 80, "name_when_verified": long_was}
    fake.routes[f"GET /v0/groups/{GID}"] = info
    for line in fake.run("groups", "show", GID).stdout.splitlines():
        assert columns(line) <= 100, line


def test_a_member_verified_before_names_were_kept_shows_the_oldest_one_known(fake: Fake) -> None:
    info = group_info(verified=True)
    info["members"][1] |= {
        "display_name": "Three",
        "verified_name_recorded": False,
        "last_known_name": "Vera",
        "previous_display_name": "Two",
        "state": "verified",
    }
    fake.routes[f"GET /v0/groups/{GID}"] = info
    shown = fake.run("groups", "show", GID).stdout
    assert f'"Three" [{_short_for(BOB)}] (verified; its name then isn\'t known)' in shown
    assert '    last known   "Vera"\n    name before  "Two"\n' in shown
    assert (
        json.loads(fake.run("groups", "show", GID, "--json").stdout)["members"][1][
            "last_known_name"
        ]
        == "Vera"
    )


def test_the_members_line_says_what_holds_for_its_verified_devices(fake: Fake) -> None:
    info = group_info()
    info["members"][1] |= {"display_name": "Marko", "name_when_verified": "Priya"}
    (one,) = info["members"][1]["instances"]
    info["members"][1]["instances"] = [one | {"verified": True}, one | {"verified": False}]
    fake.routes[f"GET /v0/groups/{GID}"] = info
    shown = " ".join(fake.run("groups", "show", GID).stdout.split())
    assert '(not verified; 1 of 2 devices verified as "Priya", renamed since)' in shown


def _renamed_routes(fake: Fake, before: dict[str, Any], after: dict[str, Any]) -> None:
    sas_routes(fake, run_view(), run_view(**before))
    fake.routes[f"POST /v0/groups/{GID}/members/{BOB}/verify"] = {"verified": True, **after}


def _posts(fake: Fake, end: str) -> int:
    return sum(path.endswith(end) for _, path, *_ in fake.calls)


@pytest.mark.parametrize(("to", "said"), [("Marko", 'called "Marko"'), (None, "without a name")])
def test_verify_tells_of_a_new_name_before_it_records(
    fake: Fake, to: str | None, said: str
) -> None:
    _renamed_routes(fake, {"renamed_to": to}, {"renamed_to": to})
    result = fake.run("verify", GID, input="y\ny\ny\n")
    assert result.exit_code == 0, result.output
    out = " ".join(result.output.split())
    assert f'"bob" changed its name since you started to compare: it is now {said}.' in out
    assert 'What you confirm counts for "bob".' in out
    assert "while you answered" not in out, "told once"

    _renamed_routes(fake, {"renamed_to": to}, {})
    before = _posts(fake, "/verify")
    result = fake.run("verify", GID, input="y\ny\nn\n")
    assert result.exit_code == cli.EXIT_REFUSED
    assert _posts(fake, "/verify") == before, "nothing was confirmed"


def test_verify_tells_of_a_new_name_after_it_when_it_came_too_late(fake: Fake) -> None:
    _renamed_routes(fake, {}, {"renamed_to": "Marko"})
    result = fake.run("verify", GID, input="y\ny\n")
    assert result.exit_code == 0, result.output
    out = " ".join(result.output.split())
    assert '"bob" changed its name while you answered: it is now called "Marko".' in out
    assert 'What you confirmed counts for "bob".' in out


def test_verify_shows_the_name_that_the_comparison_has(fake: Fake) -> None:
    """It may have changed since the group was read."""
    sas_routes(fake, name="Marko")
    out = fake.run("verify", GID, input="y\ny\n").output
    assert 'Comparing short codes with "Marko" [' in out
    assert 'Does "Marko"\'s human read exactly this code?' in out


def test_the_event_of_a_new_name_says_what_the_codes_were_compared_under() -> None:
    short = _short_for(BOB)
    who = f"[{short}]"
    was = {"name_when_verified": "Priya"}
    yes: dict[str, Any] = {"verified": True}
    for data, said in (
        ({"from": "Priya", "to": "Marko"}, f'"Priya" is now called "Marko" {who}.'),
        (
            {"from": "Priya", "to": "Marko", **yes, **was},
            f'"Priya" is now called "Marko" {who}. You compared codes under "Priya".',
        ),
        (
            {"from": "A", "to": "B", "changes": 19, **yes, **was},
            f'"A" changed its name 19 times and is now called "B" {who}. '
            'You compared codes under "Priya".',
        ),
        (
            {"from": "A", "to": "A", "changes": 2},
            f'"A" changed its name 2 times and is "A" again {who}.',
        ),
        ({"from": "A", "to": None}, f'"A" has no name any more {who}.'),
        ({"from": None, "to": "B"}, f'A member without a name is now called "B" {who}.'),
        (
            {"from": None, "to": None, "changes": 2},
            f"A member without a name changed its name 2 times and has no name again {who}.",
        ),
        (
            {"from": "B", "to": "Priya", **yes},
            f'"B" is now called "Priya" {who}. You compared codes under that name.',
        ),
        (
            {"from": "A", "to": "B", **yes, "verified_name_recorded": False},
            f'"A" is now called "B" {who}. You compared codes with it, but its name then '
            "isn't known.",
        ),
    ):
        assert role_notices._renamed(
            {"identity": BOB, "short_id": short, "changes": 1, **data}
        ) == [said]
