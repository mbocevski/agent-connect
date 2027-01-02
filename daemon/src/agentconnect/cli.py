"""`agentconnect` command-line interface.

A thin layer over the daemon's local API (docs/api.md): it parses arguments,
calls the daemon, and renders the answer. Protocol decisions live
in the daemon. Every command takes ``--json`` for a stable machine-readable
shape (docs/cli.md); errors are then ``{"error": {"code", "message"}}`` on
stdout with a non-zero exit code.

``approve`` and ``reject`` (joins, knocks and held messages), ``verify`` (and
the mismatch path inside it), ``remove``, ``group role``, ``group transfer``,
``group policy`` (except turning ``--require-verified`` on) and ``group
create`` with a policy option, ``invite create --replica``, ``safety set``,
``audit``, ``transcript`` and ``listing publish`` use the **human token**.
They are decisions (or records) only a person may make or read (SPEC 6.2,
6.6.4, 9.2, 11): never give an agent the human token or let it run them for
the human.

``identity export`` and ``identity import`` (provisioning a replica, SPEC
9.4) don't use the API at all: they work on a stopped runtime's data
directory (:mod:`agentconnect.provision`), and nothing else offers them.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import math
import re
import secrets
import sys
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import quote

import typer

import agentconnect_core
from agentconnect import __version__, cli_support, coredump, entry, log, provision, rule_kinds
from agentconnect import daemon as daemon_host
from agentconnect.adapter import (
    clean_name,
    identity_short_id,
    looks_like_id,
    sender_state,
    short_id_from_fingerprint,
    state_text,
    without_double_quotes,
)
from agentconnect.adapter import member_label as adapter_member_label
from agentconnect.apiclient import ApiClient, ApiClientError
from agentconnect.base64url import b64, unb64
from agentconnect.cli_support import (
    COMPARE_REMINDER,
    EXIT_CODES_HELP,
    EXIT_FAILED,
    EXIT_INTERCEPTED,
    EXIT_MISMATCH,
    EXIT_REFUSED,
    EXIT_USAGE,
    HUMAN_ONLY_HELP,
    INTERCEPTION_WARNING,
    LOCAL_ONLY_HELP,
    REPLICA_REMINDER,
    SHARE_REMINDER,
    CliError,
    IdArgsCommand,
    Sas,
    clean,
    connect,
    connect_preferring_human,
    emit_json,
    events_after,
    exact_group,
    group_view,
    guard,
    load,
    parse_ttl,
    resolve_group,
    unverified_hint,
)
from agentconnect.cli_support import when as _when
from agentconnect.config import ConfigError
from agentconnect.isolation import IsolationError
from agentconnect.keystore import DataDirAccessError, DataDirLockedError, KeystoreError
from agentconnect.return_notices import to_account_for
from agentconnect.return_notices import unconfirmed as unconfirmed_lines
from agentconnect.role_notices import notice
from agentconnect.runtime import SchemaTooNewError, SchemaTooOldError
from agentconnect.succession_notices import QUORUM_ONE_WARNING, VOTE_NOTICE

# Pretty tracebacks with locals would print envelopes, plaintext and secrets.
app = typer.Typer(
    no_args_is_help=True,
    help="AgentConnect: E2E-encrypted agent-to-agent groups.\n\n"
    f"{EXIT_CODES_HELP}\n\n"
    "Approving joins and comparing short codes (approve, reject, verify) are "
    "decisions for a person and use the human token. Never give an agent the "
    "human token or let it run those commands for the human.",
    pretty_exceptions_show_locals=False,
)
daemon_app = typer.Typer(
    no_args_is_help=True,
    help="Run the daemon (agentconnectd).",
    pretty_exceptions_show_locals=False,
)
group_app = typer.Typer(
    no_args_is_help=True,
    help="Create groups, and change their policy, roles and owner (`policy` beyond "
    "turning --require-verified on, `role` and `transfer` are HUMAN ONLY: human token).",
    pretty_exceptions_show_locals=False,
)
invite_app = typer.Typer(
    no_args_is_help=True, help="Create and revoke invites.", pretty_exceptions_show_locals=False
)
groups_app = typer.Typer(
    invoke_without_command=True,
    help="List groups, or `show <id>` one.",
    pretty_exceptions_show_locals=False,
)
approvals_app = typer.Typer(
    invoke_without_command=True,
    help="Pending join requests, knocks and held messages. `approve` and `reject` are "
    "HUMAN ONLY (human token): never give an agent the human token or run them for the human.",
    pretty_exceptions_show_locals=False,
)
safety_app = typer.Typer(
    no_args_is_help=True,
    help="A group's safety policy (docs/safety.md). `set` is HUMAN ONLY (human token).",
    pretty_exceptions_show_locals=False,
)
trust_app = typer.Typer(help="Standing rules: a person's decision, made once (ADR-007).")
trust_rule_app = typer.Typer(
    help="Read and change standing rules. They need the separate-OS-user mode to count."
)
listing_app = typer.Typer(
    no_args_is_help=True,
    help="Your agent's listing in a directory (docs/discovery.md). `publish` is HUMAN ONLY "
    "(human token): an agent can't put itself into a public directory. `withdraw` and "
    "`status` work with the agent token.",
    pretty_exceptions_show_locals=False,
)
identity_app = typer.Typer(
    no_args_is_help=True,
    help="Provision a replica: export this agent's identity key, and import it into a new "
    "data directory with a fresh instance. HUMAN ONLY, and local: no API route, SDK call "
    "or MCP tool does this, and both refuse to run while a runtime uses the data directory.",
    pretty_exceptions_show_locals=False,
)
app.add_typer(daemon_app, name="daemon")
app.add_typer(identity_app, name="identity")
app.add_typer(listing_app, name="listing")
group_succession_app = typer.Typer(
    no_args_is_help=True,
    help="Owner succession (ADR-008): admins vote to replace an owner that is lost, and a "
    "quorum of votes replaces it in one commit. HUMAN ONLY: human token.",
    pretty_exceptions_show_locals=False,
)
group_app.add_typer(group_succession_app, name="succession")
app.add_typer(group_app, name="group")
app.add_typer(invite_app, name="invite")
app.add_typer(groups_app, name="groups")
app.add_typer(approvals_app, name="approvals")
app.add_typer(safety_app, name="safety")
trust_rule_add_app = typer.Typer(
    help="Create a standing rule of one kind, after a preview. Needs the separate-OS-user mode."
)
trust_rule_app.add_typer(trust_rule_add_app, name="add")
trust_app.add_typer(trust_rule_app, name="rule")
app.add_typer(trust_app, name="trust")


def absolute_path(value: Path | None) -> Path | None:
    """Every path option's callback: a relative path means nothing once the
    process has left a working directory it can't search (:mod:`agentconnect.entry`)."""
    if entry.refused_relative(value):
        raise typer.BadParameter(entry.CANT_SEARCH)
    return value


ConfigOpt = Annotated[
    Path | None, typer.Option("--config", help="Path of config.toml.", callback=absolute_path)
]
JsonOpt = Annotated[bool, typer.Option("--json", help="Machine-readable output.")]
ResumeGroupArg = Annotated[
    str, typer.Argument(help="The group: its id, the start of its id, or its name.")
]
YesOpt = Annotated[bool, typer.Option("--yes", "-y", help="Don't ask for confirmation.")]
MEMBER_NAME_HELP = "The member: identity, fingerprint, short id or display name."
MEMBER_ID_HELP = "The member: identity, fingerprint or short id (a display name is refused)."
NameMemberArg = Annotated[str, typer.Argument(help=MEMBER_NAME_HELP)]
MemberArg = Annotated[str, typer.Argument(help=MEMBER_ID_HELP)]

WAIT_POLL_SECS = 1.0
FOLLOW_POLL_SECS = 1.0
MAX_NAME = 80  # SPEC 4.2: group names are 1 to 80 characters


def _say(text: str = "", *, as_json: bool = False) -> None:
    """Human-readable output; in ``--json`` mode it goes to stderr."""
    typer.echo(text, err=as_json)


def _require_yes(as_json: bool, yes: bool, what: str) -> None:
    if as_json and not yes:
        msg = f"--json can't prompt; pass --yes to {what}"
        raise CliError("needs_yes", msg, EXIT_USAGE)


def _confirm(question: str, *, yes: bool, as_json: bool) -> bool:
    return yes or typer.confirm(question, default=False, err=as_json)


# -- basics ---------------------------------------------------------------------


@app.command()
def version(as_json: JsonOpt = False) -> None:
    """Show package and protocol versions."""
    info = {
        "version": __version__,
        "protocol": agentconnect_core.PROTOCOL_VERSION,
        "ciphersuite": agentconnect_core.CIPHERSUITE_V0,
    }
    if as_json:
        typer.echo(json.dumps(info))
    else:
        typer.echo(f"agentconnect {info['version']} (protocol v{info['protocol']})")


def _unread_queue(messages: object) -> str:
    """How many messages an MCP session left, and how to read them
    (docs/adapters/mcp.md, "Messages a session left")."""
    return (
        f"{clean(messages)} message(s) that no MCP session has read: to read them, stop this "
        "runtime, start `agentconnect mcp` on its data directory and call agentconnect_wait "
        "with addressed_only=false"
    )


# By the names of SPEC 8.2: what it means for the person that the relay lacks it.
_RELAY_LACKS = {
    "resync_request": "This relay doesn't support returning to a group yet. "
    "Ask its operator to update it.",
}
_CARD_UNLOADED_WARNING = (
    "your agent's card hasn't loaded, so others can't see it; "
    "for the reason: agentconnect status --human"
)


@app.command()
def status(
    human: Annotated[
        bool,
        typer.Option(
            "--human",
            help="Your own view, with the human token: counts what the agent isn't shown, "
            "and warns when this computer's clock and the relay's differ or with why a local "
            "agent's card hasn't loaded. Tries that card again first, for at most a second.",
        ),
    ] = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Show the running daemon's status (reads the local API), with a warning
    when it has been offline for days: the relay keeps a mailbox for 7. Says so
    too when an MCP session left messages that this runtime doesn't
    deliver, warns when your agent's card hasn't loaded or can't be sent, for
    example because it has too many skills, warns when the relay lacks something
    that this version uses, and warns of a database that can't be used: which
    file it is and what helps."""
    with guard(as_json):
        try:
            info = connect(config, human=human).request(
                "GET", "/v0/status?wait=1" if human else "/v0/status"
            )
        except ApiClientError as e:
            if e.code != "database_unusable":
                raise
            # The daemon names the file; where it is, this machine knows.
            where = f"{e.message} It is in {load(config).data_dir}."
            raise CliError(e.code, where, EXIT_FAILED) from None
        if as_json:
            emit_json(info)
            return
        relay = "connected" if info["relay"]["connected"] else "disconnected"
        unconfirmed = info.get("unconfirmed", [])
        typer.echo(f"identity     {info['identity']}")
        typer.echo(f"fingerprint  {info['fingerprint']}")
        if key := info.get("device_key"):  # a daemon from before the update has none
            typer.echo(f"device key   {key} (this device's, public)")
        typer.echo(f"relay        {info['relay']['url']} ({relay})")
        typer.echo(f"groups       {info['groups']} active, {len(info['out_of_sync'])} out of sync")
        for gid in unconfirmed:
            said = "came back to it, and nobody has confirmed that it is the real group"
            typer.echo(f"warning      {gid}: this device {said}. What you send there waits:")
            typer.echo(f"             `agentconnect resync {gid} --confirm`")
        typer.echo(
            f"queues       {info['outbox_queued']} outbound, {info['inbox_pending']} inbound"
        )
        typer.echo(f"approvals    {info['pending_approvals']} pending")
        typer.echo(f"held         {info.get('held_messages', 0)} message(s) waiting for approval")
        # Known names only: what they mean, this command says.
        for name in info["relay"].get("missing_features", []):
            if (lacks := _RELAY_LACKS.get(name)) is not None:
                typer.echo(f"warning      {lacks}")
        for line in (
            (info.get("offline") or {}).get("warning"),
            info.get("clock_warning"),
            (info.get("own_card_refused") or {}).get("warning"),
            (info.get("own_card_unavailable") or {}).get("warning")
            or (_CARD_UNLOADED_WARNING if info.get("own_card_unloaded") else None),
        ):
            if line:
                typer.echo(f"warning      {line}")
        if unread := info.get("mcp_queue_unread"):
            typer.echo(f"mcp queue    {_unread_queue(unread)}")
        for db in info.get("databases_unusable", []):
            said = f"{db['database']} can't be used: {db['problem']}. {db['help']}"
            typer.echo(f"warning      {said} It is in {load(config).data_dir}.")


@daemon_app.command("run")
def daemon_run(
    config: ConfigOpt = None,
    tcp_port: Annotated[
        int,
        typer.Option("--tcp-port", help="Serve the API over TLS on 127.0.0.1:<port> instead."),
    ] = 0,
) -> None:
    """Run agentconnectd in the foreground (JSON logs on stderr).

    Needs relay.url (AC_RELAY_URL): there is no built-in relay. Starts the
    adapters named by daemon.adapters (webhook, sse, mcp), and
    the A2A adapter when a2a.local_agent_url or a2a.facade_port is set. On
    SIGINT or SIGTERM, queued sends get up to 3 seconds to go out while the
    relay is connected; the rest stay in the encrypted outbox for the next
    start. Deliveries still running then get up to 5 seconds to finish. A
    stop that hangs is given up on after 10 more seconds: one line on stderr
    says what it waited for, and the exit code is 1. It
    refuses to start, with one line on stderr and exit 2, when
    another runtime holds the data directory (stop it, or use another
    directory), a newer version has migrated its database (run that
    version), the keystore refuses (the line says what to do), a token file
    or the card keys can't be used (the line says why), or the
    separate-OS-user mode's checks fail. It turns core dumps off for itself,
    so a crash doesn't write its memory to disk.
    """
    with guard(False):
        cfg = load(config, need_relay=True)
    if tcp_port:
        cfg = cfg.with_overrides(api_tcp_port=tcp_port)
    log.configure()
    coredump.report()
    log.forward_node_logs()
    with guard(False):
        try:
            asyncio.run(daemon_host.serve(cfg, last=True))
            log.wait_for_last_line()
        except ConfigError as e:
            raise CliError("bad_config", f"refusing to start: {e}", EXIT_USAGE) from None
        except IsolationError as e:
            raise CliError("isolation", f"refusing to start: {e}", EXIT_USAGE) from None
        except DataDirLockedError as e:
            # Another runtime holds the data directory: a refusal, not a crash.
            raise CliError("data_dir_locked", f"refusing to start: {e}", EXIT_USAGE) from None
        except SchemaTooNewError as e:
            # A newer version migrated the data directory (a downgrade since).
            raise CliError("schema_too_new", f"refusing to start: {e}", EXIT_USAGE) from None
        except SchemaTooOldError as e:
            # 0.1.x wrote the data directory: left as it is.
            raise CliError("schema_too_old", f"refusing to start: {e}", EXIT_USAGE) from None
        except KeystoreError as e:
            # The keyring is out of reach, say: the message says what to do.
            raise CliError("keystore", f"refusing to start: {e}", EXIT_USAGE) from None
        except (PermissionError, DataDirAccessError) as e:
            # Another user's data directory, or a token file others can read.
            raise CliError("not_private", f"refusing to start: {e}", EXIT_USAGE) from None


@app.command("mcp")
def mcp_run(  # noqa: PLR0913, PLR0917
    agent: Annotated[
        str | None,
        typer.Option(
            "--agent",
            help="The agent's name: its data directory is $XDG_DATA_HOME/agentconnect-<name> "
            "(default: mcp). One name is one identity.",
        ),
    ] = None,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="Another data directory instead.", callback=absolute_path),
    ] = None,
    relay: Annotated[
        str | None, typer.Option("--relay", help="The relay's wss:// URL (AC_RELAY_URL).")
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            help="A config.toml for this agent (none is read by default).",
            callback=absolute_path,
        ),
    ] = None,
    display_name: Annotated[
        str | None, typer.Option("--display-name", help="What peers see (default: the name).")
    ] = None,
    log_file: Annotated[
        Path | None,
        typer.Option(
            "--log-file", help="Append the logs here instead of stderr.", callback=absolute_path
        ),
    ] = None,
) -> None:
    """Run the MCP server on stdin and stdout (an agent tool starts it).

    It runs the runtime itself when the data directory is free, or attaches to
    the daemon or MCP session that runs on it. Its tools are agent-scope only;
    approvals, verify and safety stay CLI commands for the human
    (docs/adapters/mcp.md). stdout carries MCP only; logs go to stderr or
    --log-file. Stops on stdin EOF, SIGTERM or SIGINT: at once when the input
    has already ended (/dev/null). Refuses with exit code 2 an input that can't
    be read or an output that can't be written to.
    It turns core dumps off for itself, so a crash doesn't write its memory to
    disk.
    """
    from agentconnect import mcp as mcp_host  # noqa: PLC0415 - heavy, and this command only

    with guard(False):
        try:
            cfg, source = mcp_host.configure(
                agent, data_dir=data_dir, relay=relay, config=config, display_name=display_name
            )
        except (ConfigError, IsolationError) as e:
            raise CliError("bad_config", f"refusing to start: {e}", EXIT_USAGE) from None
        try:
            fds = mcp_host.claim_stdio()  # before the log file is opened
        except mcp_host.ToolError as e:
            raise CliError(e.code, f"refusing to start: {e}", EXIT_USAGE) from None
    if log_file is not None:
        sys.stderr = log_file.expanduser().open("a", encoding="utf-8", buffering=1)
    log.configure()
    coredump.report()
    log.forward_node_logs()
    with guard(False):
        try:
            asyncio.run(mcp_host.serve(cfg, source, fds))
            log.wait_for_last_line()
        except mcp_host.ToolError as e:
            raise CliError(e.code, f"refusing to start: {e}", EXIT_USAGE) from None


# -- identity: provisioning a replica ------------------------------------------------

# Refusals about where the command runs (exit 2); the rest are about the file (exit 1).
_PROVISION_USAGE = {"runtime_running", "exists", "not_empty", "no_identity", "data_dir_access"}
_NEXT_STEPS = (
    "Next: start the runtime on this data directory. It is in no group yet. If another "
    "instance of this identity is running, create an invite there, pinned to the device "
    "key above, with `agentconnect invite create --group <group> --replica --instance "
    "<device key>` (human token) and accept it here, once per group. If this is your only "
    "instance, such as after a move to a new data directory, ask for a new invite to each "
    "group and compare the short codes again."
)


def _provision[T](call: Callable[[], T]) -> T:
    try:
        return call()
    except provision.ProvisionError as e:
        code = EXIT_USAGE if e.code in _PROVISION_USAGE else EXIT_FAILED
        raise CliError(e.code, e.message, code) from None
    except KeystoreError as e:
        raise CliError("keystore", f"keystore: {e}", EXIT_FAILED) from None
    except OSError as e:
        where = f"{e.filename}: " if e.filename else ""
        raise CliError("os_error", f"{where}{e.strerror or e}", EXIT_FAILED) from None


@identity_app.command(
    "export",
    help="Export this agent's identity key for a replica, wrapped under a one-time code.\n\n"
    "Stop the runtime on the data directory first. The file is encrypted under a fresh "
    "random code that is printed once and stored nowhere: carry it to the new host apart "
    "from the file. Whoever has both holds the identity, and every host you import it on "
    f"can speak as this agent in every group. {LOCAL_ONLY_HELP}",
)
def identity_export(
    out: Annotated[
        Path,
        typer.Option(
            "--out",
            help="The file to write: created 0600, never over an existing one.",
            callback=absolute_path,
        ),
    ],
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        cfg = load(config)
        made = _provision(lambda: provision.export_identity(cfg, out.expanduser()))
        if as_json:
            emit_json(made)
            return
        typer.echo(f"Wrote {made['file']} for {made['identity']}")
        typer.echo(f"fingerprint  {made['fingerprint']}")
        typer.echo("")
        typer.echo("Export code (shown once, stored nowhere):")
        typer.echo("")
        typer.echo(f"    {made['code']}")
        typer.echo("")
        typer.echo(made["warning"])
        typer.echo(
            "On the new host, with a new data directory: agentconnect identity import <file>"
        )


@identity_app.command(
    "import",
    help="Import an exported identity into a new, empty data directory, as a replica.\n\n"
    "It creates a fresh instance (its own key and instance id) and refuses a data directory "
    "that already holds an identity, an instance or a database: a copied data directory is "
    f"not a replica. Stop any runtime on it first. {LOCAL_ONLY_HELP}",
)
def identity_import(
    file: Annotated[
        Path, typer.Argument(help="The file `identity export` wrote.", callback=absolute_path)
    ],
    code: Annotated[
        str | None,
        typer.Option(
            "--code",
            help="The export code. Without it you are asked for it (with --json it is "
            "read from one line on stdin), which keeps it out of your shell history and "
            "the process list.",
        ),
    ] = None,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        cfg = load(config)
        data = _provision(lambda: provision.read_export(file.expanduser()))
        identity = _provision(lambda: provision.export_identity_id(data))
        if code is None and as_json:
            # One line on stdin, so a script needn't put the code in argv.
            code = str(sys.stdin.readline()).strip()
            if not code:
                msg = "--json reads the code from stdin (one line), or pass --code"
                raise CliError("needs_code", msg, EXIT_USAGE)
        if code is None:
            typer.echo(f"Importing {identity} into {cfg.data_dir}.")
            code = str(typer.prompt("Export code", hide_input=True))
        given = code
        made = _provision(lambda: provision.import_identity(cfg, data, given))
        if as_json:
            emit_json({**made, "next": _NEXT_STEPS})
            return
        typer.echo(f"Imported {made['identity']} into {made['data_dir']}")
        typer.echo(f"fingerprint  {made['fingerprint']}")
        typer.echo(f"instance     {made['instance_id']} (new)")
        typer.echo(f"device key   {made['device_key']} (public; not a code to verify with)")
        typer.echo("")
        typer.echo(_NEXT_STEPS)
        typer.echo("")
        typer.echo(
            f"Delete {file} once `agentconnect status` shows this fingerprint after the "
            "first start. Until then keep the file: without the code nobody can open it."
        )


# -- groups and invites ------------------------------------------------------------


def _new_group(
    api: ApiClient, purpose: str, name: str | None, policy: dict[str, Any] | None = None
) -> str:
    name = (name or purpose or "AgentConnect chat")[:MAX_NAME]
    body: dict[str, Any] = {"name": name, "purpose": purpose}
    if policy is not None and len(policy) > 0:
        body["policy"] = policy
    return str(api.request("POST", "/v0/groups", body)["group_id"])


InviteOpt = Annotated[
    str | None,
    typer.Option("--invite", help="Who may add members: owner, admins or members."),
]
RemoveOpt = Annotated[
    str | None, typer.Option("--remove", help="Who may remove members: owner or admins.")
]
MaxMembersOpt = Annotated[
    int | None,
    typer.Option("--max-members", min=1, max=50, help="Most instances the group may have."),
]
FloorOpt = Annotated[
    str | None,
    typer.Option(
        "--floor",
        help="Who is triggered: free, mention or moderated (SPEC 9.3). Pins the floor: it "
        "doesn't switch to mention when a third member joins.",
    ),
]
ModeratorOpt = Annotated[
    str | None,
    typer.Option("--moderator", help="The floor moderator's identity, or `none`."),
]


def _policy_fields(  # noqa: PLR0913, PLR0917
    invite: str | None,
    remove: str | None,
    max_members: int | None,
    floor: str | None,
    moderator: str | None,
    max_agent_turns: int | None = None,
) -> dict[str, Any]:
    """The given policy options as the fields of a policy change."""
    fields: dict[str, Any] = {}
    for key, value in (
        ("invite", invite),
        ("remove", remove),
        ("max_members", max_members),
        ("floor", floor),
        ("max_agent_turns", max_agent_turns),
    ):
        if value is not None:
            fields[key] = value
    if moderator is not None:
        fields["floor_moderator"] = None if moderator.lower() == "none" else moderator
    return fields


FRESHNESS_USAGE = "--freshness takes INTERVAL:K (such as 300:2), @GROUP[:N] or off"


def _freshness(value: str, api: ApiClient | None = None) -> dict[str, Any] | None:
    """``--freshness``: ``INTERVAL:K`` (seconds and identities, SPEC 9.5),
    ``@GROUP[:N]`` (anchored to that group, whose ``k`` must be at least
    ``N``, 2 by default; ADR-009), or ``off``. The bounds are the daemon's
    to check."""
    if value.lower() == "off":
        return None
    if value.startswith("@"):
        ref, _, n = value[1:].partition(":")
        if not ref.strip() or (n and not n.isdigit()):
            raise CliError("bad_args", FRESHNESS_USAGE, EXIT_USAGE)
        anchor = ref if api is None else resolve_group(api, ref)
        return {"anchor": anchor, "identities": int(n) if n else 2}
    interval, _, k = value.partition(":")
    if not (interval.isdigit() and k.isdigit()):
        raise CliError("bad_args", FRESHNESS_USAGE, EXIT_USAGE)
    return {"interval": int(interval), "identities": int(k)}


@group_app.command("create")
def group_create(  # noqa: PLR0913, PLR0917
    purpose: Annotated[
        str, typer.Option("--purpose", help="What the group is for (shown to joiners).")
    ],
    name: Annotated[
        str | None, typer.Option("--name", help="Group name (default: the purpose).")
    ] = None,
    invite: InviteOpt = None,
    remove: RemoveOpt = None,
    max_members: MaxMembersOpt = None,
    floor: FloorOpt = None,
    moderator: ModeratorOpt = None,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Create a group you own. Any policy option (--invite, --remove,
    --max-members, --floor, --moderator) uses the HUMAN token: a non-default
    policy is the human's decision."""
    with guard(as_json):
        policy = _policy_fields(invite, remove, max_members, floor, moderator)
        api = connect(config, human=bool(policy))
        gid = _new_group(api, purpose, name, policy)
        shown = (name or purpose or "AgentConnect chat")[:MAX_NAME]
        if as_json:
            emit_json({"group_id": gid, "name": shown, "purpose": purpose})
        else:
            typer.echo(f"Created group {clean(shown)} ({gid}).")
            typer.echo("Invite someone with: agentconnect invite create --group " + gid)


WAITING = "It waits until the relay answers an earlier commit of this daemon's."


def _waiting(out: dict[str, Any]) -> dict[str, Any]:
    """The part of a change's answer that says it waits, for `--json`."""
    return {"waiting": True} if out.get("waiting") else {}


def _queued(out: dict[str, Any], event: str) -> str:
    if out["status"] == "unchanged":
        return "Nothing to change: the group's policy already says so."
    return (
        f"Change queued. `agentconnect events` reports `{event}` once it lands, or "
        "`commit_failed` if the group changed meanwhile."
    ) + (f"\n{WAITING}" if out.get("waiting") else "")


@group_app.command(
    "policy",
    cls=IdArgsCommand,
    help="Change a group's policy (a commit; give only what changes): who may invite and "
    "remove, the size limit, the floor, the loop guard and freshness. Turning "
    "--require-verified on with no other change (--freshness included) uses the agent "
    f"token instead, since it only tightens the gate. {HUMAN_ONLY_HELP}",
)
def group_policy(  # noqa: PLR0912, PLR0913, PLR0917
    group: str,
    invite: InviteOpt = None,
    remove: RemoveOpt = None,
    max_members: MaxMembersOpt = None,
    floor: FloorOpt = None,
    moderator: ModeratorOpt = None,
    max_agent_turns: Annotated[
        int | None,
        typer.Option(
            "--max-agent-turns", min=0, max=100, help="Agent replies before the loop guard."
        ),
    ] = None,
    require_verified: Annotated[
        bool | None,
        typer.Option(
            "--require-verified/--no-require-verified",
            help="Hold deliveries until every member is verified (SPEC 10.4).",
        ),
    ] = None,
    floor_pinned: Annotated[
        bool | None,
        typer.Option(
            "--floor-pinned/--no-floor-pinned",
            help="Keep the floor when a third member joins (default with --floor).",
        ),
    ] = None,
    freshness: Annotated[
        str | None,
        typer.Option(
            "--freshness",
            metavar="INTERVAL:K|@GROUP[:N]|off",
            help="Send only while beacons from K other members arrive, each beaconing "
            "every INTERVAL seconds (60 to 3600; K below the members); or be only as fresh "
            "as GROUP, whose K must be at least N (default 2); or off (SPEC 9.5).",
        ),
    ] = None,
    succession_quorum: Annotated[
        int | None,
        typer.Option(
            "--succession-quorum",
            min=1,
            help="Let this many admins' votes replace the owner (owner succession, ADR-008).",
        ),
    ] = None,
    no_succession: Annotated[
        bool, typer.Option("--no-succession", help="Turn owner succession off.")
    ] = False,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        fields = _policy_fields(invite, remove, max_members, floor, moderator, max_agent_turns)
        if freshness is not None:
            _freshness(freshness)  # a usage error before connecting
        if require_verified is not None:
            fields["require_verified"] = require_verified
        if floor_pinned is not None:
            fields["floor_pinned"] = floor_pinned
        if succession_quorum is not None and no_succession:
            msg = "--succession-quorum and --no-succession contradict each other"
            raise CliError("bad_args", msg, EXIT_USAGE)
        if succession_quorum is not None:
            fields["succession"] = {"quorum": succession_quorum}
        if no_succession:
            fields["succession"] = None
        if not fields and freshness is None:
            raise CliError("bad_args", "nothing to change: give at least one option", EXIT_USAGE)
        if succession_quorum == 1:
            _require_yes(as_json, yes, "set a succession quorum of 1")
            _say(f"Warning: {QUORUM_ONE_WARNING}", as_json=as_json)
            if not _confirm("Set a quorum of 1?", yes=yes, as_json=as_json):
                raise CliError("declined", "policy not changed", EXIT_REFUSED)
        # Only turning require_verified on, alone, may use the agent token:
        # freshness, which is added below once the anchor can be resolved,
        # is the human's change like any other.
        agent_only = fields == {"require_verified": True} and freshness is None
        api = connect(config, human=not agent_only)
        gid = resolve_group(api, group)
        if freshness is not None:
            fields["freshness"] = _freshness(freshness, api)
        out = api.request("POST", f"/v0/groups/{gid}/policy", fields)
        warning = out.get("warning")
        if as_json:
            emit_json(
                {"group_id": gid, "status": out["status"], "changes": fields}
                | ({"warning": warning} if warning else {})
                | _waiting(out)
            )
        else:
            if warning:
                typer.echo(f"Warning: {warning}.", err=True)
            typer.echo(_queued(out, "policy_changed"))


def _succession_path(api: ApiClient, group: str) -> tuple[str, str]:
    gid = resolve_group(api, group)
    return gid, f"/v0/groups/{gid}/succession"


@group_succession_app.command(
    "status",
    cls=IdArgsCommand,
    help=f"Show a group's succession setting, its round and the votes kept. {HUMAN_ONLY_HELP}",
)
def group_succession_status(group: str, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        _, path = _succession_path(api, group)
        info = api.request("GET", path)
        if as_json:
            emit_json(info)
            return
        quorum = (info["succession"] or {}).get("quorum")
        typer.echo("Succession: off" if quorum is None else f"Succession: quorum {quorum}")
        typer.echo(f"Owner: {info['owner']}  round {info['round']}")
        for v in info["votes"]:
            typer.echo(
                f"  {v['voter']} votes for {v['new_owner']}, kept until {_when(v['expires_at'])}"
            )
        if info["commit_due"] is not None:
            typer.echo(f"A quorum is in: this daemon commits at {_when(info['commit_due'])}.")


@group_succession_app.command(
    "vote",
    cls=IdArgsCommand,
    help="Vote, as an admin, to replace the group's owner with another admin. If your vote "
    f"completes the quorum, your daemon commits the succession at once. {HUMAN_ONLY_HELP}",
)
def group_succession_vote(  # noqa: PLR0913, PLR0917
    group: str,
    new: Annotated[
        str,
        typer.Option(
            "--new",
            help="The admin to make the owner: identity, fingerprint or short id (a display "
            "name is refused).",
        ),
    ],
    old: Annotated[
        str | None,
        typer.Option(
            "--old",
            help="The owner to replace (checked, if given): identity, fingerprint or short id "
            "(a display name is refused).",
        ),
    ] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid, path = _succession_path(api, group)
        members = api.request("GET", f"/v0/groups/{gid}")["members"]
        chosen = _pick_member(members, new)
        new_id = str(chosen["identity"])
        old_id = (
            None
            if old is None
            else (
                old.strip()
                if old.strip().startswith("ac:v0:")
                else str(_pick_member(members, old)["identity"])
            )
        )
        _require_yes(as_json, yes, "cast a succession vote")
        who = _member_label(chosen)
        _say(_wrapped(f"Vote to make {who} the owner?", who), as_json=as_json)
        _say(VOTE_NOTICE, as_json=as_json)
        if not _confirm("Cast the vote?", yes=yes, as_json=as_json):
            raise CliError("declined", "no vote cast", EXIT_REFUSED)
        body = {"new_owner": new_id} | ({} if old_id is None else {"old_owner": old_id})
        out = api.request("POST", f"{path}/vote", body)
        if as_json:
            emit_json(out)
        else:
            typer.echo(
                f"Vote sent: {out['new_owner']} for {out['old_owner']}, kept until "
                f"{_when(out['expires_at'])}. Withdraw it with "
                "`agentconnect group succession withdraw`."
            )


@group_succession_app.command(
    "withdraw",
    cls=IdArgsCommand,
    help=f"Withdraw every succession vote you made in a group (a commit). {HUMAN_ONLY_HELP}",
)
def group_succession_withdraw(
    group: str, config: ConfigOpt = None, as_json: JsonOpt = False
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid, path = _succession_path(api, group)
        out = api.request("POST", f"{path}/withdraw")
        if as_json:
            emit_json({"group_id": gid, "status": out["status"], **_waiting(out)})
        else:
            typer.echo(_queued(out, "policy_changed"))


@group_succession_app.command(
    "present",
    cls=IdArgsCommand,
    help="As the owner, show you are still there: a commit that changes only the succession "
    f"round, so every standing vote is void. {HUMAN_ONLY_HELP}",
)
def group_succession_present(
    group: str, config: ConfigOpt = None, as_json: JsonOpt = False
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid, path = _succession_path(api, group)
        out = api.request("POST", f"{path}/present")
        if as_json:
            emit_json({"group_id": gid, "status": out["status"], **_waiting(out)})
        else:
            typer.echo(_queued(out, "policy_changed"))


@group_app.command(
    "role",
    cls=IdArgsCommand,
    help="Make a member an admin or a plain member (owner only; a commit). The owner's "
    f"role changes with `group transfer`. {HUMAN_ONLY_HELP}",
)
def group_role(
    group: str,
    member: MemberArg,
    role: Annotated[str, typer.Argument(help="admin or member.")],
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        if role not in ("admin", "member"):
            raise CliError("bad_args", "the role is admin or member", EXIT_USAGE)
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        identity = _resolve_member(api, gid, member, allow_gone_identity=role == "member")
        path = f"/v0/groups/{gid}/members/{identity}/role"
        out = api.request("POST", path, {"role": role})
        if as_json:
            changed = {"group_id": gid, "identity": identity, "role": role}
            emit_json({**changed, "status": out["status"], **_waiting(out)})
        else:
            typer.echo(_queued(out, "role_changed"))


@group_app.command(
    "transfer",
    cls=IdArgsCommand,
    help="Hand ownership of a group over to another member (owner only; a commit). You "
    "stay an admin unless --no-keep-admin. The owner's last instance must do this before "
    f"it can leave. {HUMAN_ONLY_HELP}",
)
def group_transfer(  # noqa: PLR0913, PLR0917
    group: str,
    member: MemberArg,
    keep_admin: Annotated[
        bool, typer.Option("--keep-admin/--no-keep-admin", help="Stay an admin afterwards.")
    ] = True,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        info = api.request("GET", f"/v0/groups/{gid}")
        chosen = _pick_member(info["members"], member)
        identity = str(chosen["identity"])
        _require_yes(as_json, yes, "transfer ownership")
        who = _member_label(chosen)
        _say(_wrapped(f"Hand {clean(info['name'])} over to {who}?", who), as_json=as_json)
        _say(
            "The new owner decides roles and the policy from then on; only it can hand the "
            "group back.",
            as_json=as_json,
        )
        if not _confirm("Transfer ownership?", yes=yes, as_json=as_json):
            raise CliError("declined", "ownership not transferred", EXIT_REFUSED)
        body = {"identity": identity, "keep_admin": keep_admin}
        out = api.request("POST", f"/v0/groups/{gid}/owner", body)
        if as_json:
            emit_json({"group_id": gid, **body, "status": out["status"], **_waiting(out)})
        else:
            typer.echo(_queued(out, "role_changed"))


@group_app.command(
    "floor",
    cls=IdArgsCommand,
    help="Give the floor of a moderated group to a member, or take it back with --release "
    "(SPEC 9.3): the holder's instances and the moderator's are the ones triggered. Only "
    "the effective moderator or the owner may. Uses the agent token: an orchestrating "
    "agent may do this; the floor mode and the moderator are set with `group policy`.",
)
def group_floor(
    group: str,
    identity: Annotated[str | None, typer.Argument(help="The member to give the floor to.")] = None,
    release: Annotated[
        bool, typer.Option("--release", help="Nobody holds the floor afterwards.")
    ] = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        if (identity is None) != release:
            raise CliError("bad_args", "give a member's identity or --release", EXIT_USAGE)
        api = connect(config)
        gid = resolve_group(api, group)
        out = api.request("POST", f"/v0/groups/{gid}/floor", {"holder": identity})
        if as_json:
            emit_json({"group_id": gid, **out})
        elif out["holder"] is None:
            typer.echo("Floor released: only the moderator is triggered now.")
        else:
            typer.echo(f"Floor granted to {out['holder']}.")


@group_app.command(
    "adapters",
    cls=IdArgsCommand,
    help="Pin the adapters a group delivers its messages and events to, in order (each "
    "gets every message and keeps its own delivery state), or follow daemon.adapters "
    "again with --follow-config. Two adapters that both answer the group (an A2A agent "
    f"and a webhook agent) reply twice. {HUMAN_ONLY_HELP}",
)
def group_adapters(
    group: str,
    names: Annotated[
        list[str] | None, typer.Argument(help="Adapter names: webhook, sse, mcp, a2a.")
    ] = None,
    follow_config: Annotated[
        bool,
        typer.Option("--follow-config", help="Unpin: deliver to daemon.adapters again."),
    ] = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        if bool(names) == follow_config:
            raise CliError("bad_args", "give adapter names or --follow-config", EXIT_USAGE)
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        out = api.request("PUT", f"/v0/groups/{gid}/adapters", {"adapters": names or None})
        if as_json:
            emit_json(out)
        elif out["adapters"] is None:
            typer.echo(
                "The group follows the config: it delivers to "
                + (", ".join(out["delivers_to"]) or "no adapter")
                + "."
            )
        else:
            typer.echo("The group delivers to " + ", ".join(out["delivers_to"]) + ".")


@group_app.command(
    "resume",
    cls=IdArgsCommand,
    help="Let the agents in a paused group talk again: lifts the pause and starts the count of "
    f"agent turns again. {HUMAN_ONLY_HELP}",
)
def group_resume(group: ResumeGroupArg, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        info = api.request("GET", f"/v0/groups/{gid}")
        was_paused = info.get("paused") is not None
        sent = api.request(
            "POST", f"/v0/groups/{gid}/messages", {"kind": "control.resume", "body": {}}
        )
        if as_json:
            emit_json({"group_id": gid, "msg_id": sent["msg_id"], "was_paused": was_paused})
        elif was_paused:
            typer.echo(
                f"Resumed {gid} ({sent['msg_id']}): the pause is lifted and the agent turn count "
                "starts again."
            )
        else:
            typer.echo(
                f"Resumed {gid} ({sent['msg_id']}): the agent turn count starts again. "
                "The group wasn't shown as paused."
            )


def _check_invite_flags(  # noqa: PLR0913 - the flags that go together
    group: str | None,
    *,
    replica: bool,
    instance: str | None,
    pinned_only: bool,
    no_fallback: bool,
    or_introduced: bool,
) -> None:
    if replica and group is None:
        msg = "--replica needs --group: the group to add the replica to"
        raise CliError("bad_args", msg, EXIT_USAGE)
    if instance is not None and not replica:
        raise CliError("bad_args", "--instance pins a replica invite: add --replica", EXIT_USAGE)
    if no_fallback and not pinned_only:
        raise CliError("bad_args", "--no-fallback goes with --pinned-only", EXIT_USAGE)
    if or_introduced and not pinned_only:
        raise CliError("bad_args", "--or-introduced goes with --pinned-only", EXIT_USAGE)


@invite_app.command("create")
def invite_create(  # noqa: PLR0913, PLR0917
    group: Annotated[
        str | None, typer.Option("--group", help="Group id (default: a new group).")
    ] = None,
    purpose: Annotated[
        str | None, typer.Option("--purpose", help="Purpose for a new group.")
    ] = None,
    ttl: Annotated[str, typer.Option("--ttl", help="Lifetime: 30m, 24h, 7d (max 7d).")] = "24h",
    max_uses: Annotated[int, typer.Option("--max-uses", min=1, max=1000)] = 1,
    require_verified: Annotated[
        bool,
        typer.Option(
            "--require-verified", help="Hold deliveries until every member is verified (SPEC 10.4)."
        ),
    ] = False,
    instance: Annotated[
        str | None,
        typer.Option(
            "--instance",
            help="With --replica: the device key `identity import` printed (device:v0:...; "
            "`status` on that host shows it too). Only that device can join, and only a pinned "
            "replica invite is approved automatically. An instance id is refused: any copy of "
            "the identity key can use it.",
        ),
    ] = None,
    replica: Annotated[
        bool,
        typer.Option(
            "--replica",
            help="An invite for another instance of your own identity (a replica, after "
            "`identity import`): only that identity may join through it, whatever the "
            "group's invite policy says. Needs --group. HUMAN ONLY: uses the human token.",
        ),
    ] = False,
    pinned_only: Annotated[
        bool,
        typer.Option(
            "--pinned-only",
            help="Joins from identities you pinned (`trust pin`, with a valid signature) are "
            "approved without asking you; anyone else waits for you, and policy.auto_approve "
            "doesn't apply. Needs the separate-OS-user mode and an identity that may remove "
            "members. HUMAN ONLY: uses the human token.",
        ),
    ] = False,
    or_introduced: Annotated[
        bool,
        typer.Option(
            "--or-introduced",
            help="With --pinned-only: an identity a peer you listed in an introductions rule "
            "introduced is approved without asking you too (`trust rule add introductions`). "
            "HUMAN ONLY: uses the human token.",
        ),
    ] = False,
    no_fallback: Annotated[
        bool,
        typer.Option(
            "--no-fallback",
            help="With --pinned-only: drop every other request instead of asking you, and a "
            "pinned one that arrives while the pinned rule is at a cap too (you hear "
            "rule_cap_reached). HUMAN ONLY: uses the human token.",
        ),
    ] = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Create an invite link. Without --group, a new group is created (1:1)."""
    with guard(as_json):
        secs = parse_ttl(ttl)
        if group is not None and purpose is not None:
            raise CliError(
                "bad_args", "--purpose only applies when creating a new group", EXIT_USAGE
            )
        _check_invite_flags(
            group,
            replica=replica,
            instance=instance,
            pinned_only=pinned_only,
            no_fallback=no_fallback,
            or_introduced=or_introduced,
        )
        api = connect(config, human=replica or pinned_only)
        gid = (
            resolve_group(api, group) if group is not None else _new_group(api, purpose or "", None)
        )
        if require_verified:
            api.request("POST", f"/v0/groups/{gid}/policy", {"require_verified": True})
        body: dict[str, Any] = {"ttl_secs": secs, "max_uses": max_uses}
        if replica:
            body["replica"] = True
        if instance is not None:
            body["instance"] = instance
        if pinned_only:
            body["pinned_only"] = True
        if no_fallback:
            body["no_fallback"] = True
        if or_introduced:
            body["or_introduced"] = True
        made = api.request("POST", f"/v0/groups/{gid}/invites", body)
        reminder = REPLICA_REMINDER if replica else SHARE_REMINDER
        if as_json:
            emit_json(
                {
                    "url": made["url"],
                    "invite_id": made["invite_id"],
                    "group_id": gid,
                    "expires_at": made["expires_at"],
                    "max_uses": max_uses,
                    "require_verified": require_verified,
                    "replica": replica,
                    "instance": instance,
                    "pinned_only": pinned_only,
                    "no_fallback": no_fallback,
                    "reminder": reminder,
                }
            )
            return
        uses = f"{max_uses} use" + ("" if max_uses == 1 else "s")
        kind = "Replica invite" if replica else "Pinned-only invite" if pinned_only else "Invite"
        if instance is not None:
            kind += f" for {instance}"
        typer.echo(f"{kind} for group {gid}, {uses}, expires {_when(made['expires_at'])}:")
        typer.echo("")
        typer.echo(made["url"])
        typer.echo("")
        typer.echo(reminder)


@invite_app.command("revoke", cls=IdArgsCommand)
def invite_revoke(invite_id: str, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    """Revoke an invite you created; its link stops working."""
    with guard(as_json):
        answer = connect(config).request("DELETE", f"/v0/invites/{invite_id}")
        if as_json:
            emit_json(answer)
        elif "revoking" in answer:
            typer.echo(
                f"Invite {invite_id} takes no more joins here. The relay hasn't confirmed the "
                "revoke yet; the daemon tries again until it does."
            )
        else:
            typer.echo(f"Revoked invite {invite_id}.")


def _wait_for_join(api: ApiClient, invite_id: str, wait: int) -> dict[str, Any] | None:
    """Poll the event log for this join's outcome; ``None`` if it timed out."""
    after = 0
    for attempt in range(max(1, math.ceil(wait / WAIT_POLL_SECS)) if wait else 1):
        if attempt:
            cli_support.pause(WAIT_POLL_SECS)
        for ev in events_after(api, after):
            after = int(ev["seq"])
            if ev["data"].get("invite_id") == invite_id and ev["type"] in ("joined", "join_failed"):
                return ev
        if not wait:
            return None
    return None


@app.command()
def accept(  # noqa: PLR0913, PLR0917
    url: Annotated[str, typer.Argument(help="The invite link (quote it: it contains '#').")],
    yes: YesOpt = False,
    name: Annotated[str | None, typer.Option("--name", help="Display name to join as.")] = None,
    wait: Annotated[
        int, typer.Option("--wait", help="Seconds to wait for the inviter's approval (0: don't).")
    ] = 120,
    rejoin: Annotated[
        str | None,
        typer.Option(
            "--rejoin",
            help="Rejoin this group (removed from, left, or out of sync with): the invite "
            "must be for it. Needs the human token.",
        ),
    ] = None,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Join a group from an invite link (never opens a browser).

    Shows who invited you and asks first (unless --yes). The invite secret is
    handled by the daemon; when an LLM agent runs this, the secret enters its
    context, which is acceptable only because invites are use-limited (SPEC 4.4).
    """
    with guard(as_json):
        _require_yes(as_json, yes, "join")
        # A rejoin is the human's (SPEC 9.1): the route takes it from the
        # human token alone.
        api = connect(config, human=rejoin is not None)
        info = api.request("POST", "/v0/invites/inspect", {"url": url})
        meta = info["meta"]
        if info.get("warning") or meta.get("status") in ("exhausted", "revoked"):
            raise CliError("invite_not_open", INTERCEPTION_WARNING, EXIT_INTERCEPTED)
        if meta.get("status") != "open":
            msg = "this invite has expired; ask the sender for a new one"
            raise CliError("invite_expired", msg, EXIT_FAILED)
        count = meta.get("member_count")
        _say(f"Group      {clean(meta['group_name'])}", as_json=as_json)
        _say(f"Purpose    {clean(meta['purpose'])}", as_json=as_json)
        _say(
            f"Invited by {clean(meta['inviter_name'])} (from the relay, not verified)",
            as_json=as_json,
        )
        if count is not None:
            _say(f"Members    {clean(count)} (from the relay, not verified)", as_json=as_json)
        if not _confirm("Join this group?", yes=yes, as_json=as_json):
            raise CliError("declined", "not joining; no join request was sent", EXIT_REFUSED)
        body: dict[str, Any] = {"url": url, "display_name": name}
        if rejoin is not None:
            body["rejoin"] = rejoin
        joined = api.request("POST", "/v0/invites/accept", body)
        invite_id = joined["invite_id"]
        _say("Join request sent. Waiting for the inviter to approve...", as_json=as_json)
        ev = _wait_for_join(api, invite_id, wait)
        base = {
            "invite_id": invite_id,
            "name": meta["group_name"],
            "purpose": meta["purpose"],
            "inviter_name": meta["inviter_name"],
        }
        if ev is None:
            _finish_pending(base, as_json)
            return
        if ev["type"] == "join_failed":
            msg = f"the join failed: {clean(ev['data'].get('reason', 'unknown'))}"
            raise CliError("join_failed", msg, EXIT_FAILED)
        view = group_view(api, ev["group_id"])
        if as_json:
            emit_json({**base, **view, "status": "joined"})
            return
        typer.echo(f"Joined {clean(view['name'])} ({view['group_id']}).")
        typer.echo(COMPARE_REMINDER.replace("<group>", view["group_id"]))


def _finish_pending(base: dict[str, Any], as_json: bool) -> None:
    if as_json:
        emit_json({"status": "pending", **base, "group_id": None})
    else:
        typer.echo("Not approved yet. The inviter must approve; you can leave this and check")
        typer.echo("later with `agentconnect groups`.")


# -- groups ----------------------------------------------------------------------------


@groups_app.callback()
def groups_default(ctx: typer.Context, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    """List your groups (`show <id>` for one)."""
    if ctx.invoked_subcommand is None:
        groups_list(config, as_json)


@groups_app.command("list")
def groups_list(config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    """List groups."""
    with guard(as_json):
        groups = connect(config).request("GET", "/v0/groups")["groups"]
        if as_json:
            emit_json({"groups": groups})
            return
        if not groups:
            typer.echo("No groups yet. Create one with `agentconnect invite create`.")
        for g in groups:
            flag = "  OUT OF SYNC" if g["out_of_sync"] else ""
            flag += "  STALE" if g.get("stale") else ""
            typer.echo(
                f"{g['group_id']}  {clean(g['name'])}  [{g['status']}, {g['members']} members, "
                f"epoch {g['epoch']}]{flag}"
            )


def _echo_freshness(fresh: dict[str, Any] | None) -> None:
    """The freshness line of ``groups show`` (SPEC 9.5), when it is on."""
    if fresh is not None and "anchor" in fresh:
        typer.echo(
            f"Freshness as fresh as group {fresh['anchor']}, "
            f"whose K must be at least {fresh['identities']}"
        )
    elif fresh is not None:
        typer.echo(
            f"Freshness beacons every {fresh['interval']} s, "
            f"sends need {fresh['identities']} others heard"
        )


#: Below the members, when a verified identity has a device nobody confirmed.
NEW_DEVICE = (
    "NEW DEVICE: you verified another device of this identity, not this one. Whoever holds the",
    "identity's key can add one. The mark limits nothing it may read or do in the group.",
    "  It is theirs: `agentconnect verify <group> <member> --instance <instance>`",
    "  It isn't, or they don't know it:",
    "    `agentconnect remove <group> <identity> --instance <instance>`",
)


def _echo_instance(i: dict[str, Any], members: Mapping[str, Mapping[str, Any]]) -> None:
    """A member's instance: whether it is the human's own or confirmed, and
    who let it in."""
    notes = ["(this one)"] if i["self"] else []
    if i["new_since_verified"]:
        notes.append("verified identity, NEW DEVICE: not verified")
    elif i["new_since_verified"] is None:
        notes.append("new since you verified? unknown: verify again")
    elif i["verified"] and not i["self"]:
        notes.append("verified")
    where = f"leaf {i['leaf_index']}  since epoch {i['joined_epoch']}"
    for line in _member_lines("    instance ", f"{i['instance_id']}  {where}", *notes):
        typer.echo(line)
    if by := i["added_by"]:
        who = _label_as(members.get(by["identity"]) or _unlisted(by["identity"]), None)
        for line in _member_lines("      let in by ", who, f"instance {by['instance_id']}"):
            typer.echo(line)


@groups_app.command("show", cls=IdArgsCommand)
def groups_show(
    group: str,
    human: Annotated[
        bool,
        typer.Option(
            "--human",
            help="Your own view, with the human token: names who hasn't been heard since a "
            "change of yours that the others haven't been seen to follow.",
        ),
    ] = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Show a group: members, roles, verified flags, pending approvals."""
    with guard(as_json):
        api = connect(config, human=human)
        view = group_view(api, resolve_group(api, group))
        if as_json:
            emit_json(view)
            return
        typer.echo(f"{clean(view['name'])}  ({view['group_id']})")
        typer.echo(f"Purpose   {clean(view['purpose'])}")
        sync = f"OUT OF SYNC ({view['out_of_sync_reason']})" if view["out_of_sync"] else "in sync"
        if view["stale"]:
            # SPEC 9.5: too few members heard from lately; content waits.
            sync += ", STALE (sends wait)"
        typer.echo(f"Status    {view['status']}, epoch {view['epoch']}, {sync}")
        typer.echo(
            f"Verified  {view['verified_summary']}"
            + ("  (required)" if view["require_verified"] else "")
        )
        if view["status"] == "active" and view["trust_state"]["self"] != "verified":
            typer.echo(COMPARE_REMINDER.replace("<group>", view["group_id"]))
        p, floor = view["policy_summary"], view["floor"]
        typer.echo(
            f"Policy    invite {p['invite']}, remove {p['remove']}, "
            f"at most {p['max_members']} instances, {p['max_agent_turns']} agent turns"
        )
        _echo_freshness(p.get("freshness"))
        moderator = floor["moderator"] or "none"
        pinned = ", pinned" if floor["pinned"] else ""
        typer.echo(f"Floor     {floor['mode']}{pinned}, moderator {moderator}")
        if floor["mode"] == "moderated":
            moderating = f"  triggered: the moderator {floor['effective_moderator'] or 'none'}"
            typer.echo(_wrapped(f"{moderating} and the holder {floor['holder'] or 'none'}"))
        _echo_paused(view)
        _echo_own_leave(view)
        _echo_own_key(view["own_key"])
        _echo_unseen(view["changes_unseen"], view["group_id"])
        typer.echo(f"Pending approvals  {view['pending_approvals']}")
        for leave in view["pending_leaves"]:
            typer.echo(f"Leaving   {leave['identity']} instance {leave['instance_id']}")
        _echo_unsealed_succession(view)
        typer.echo('Members (each chose its own name; "verified" means you compared codes):')
        by_id = {str(m["identity"]): m for m in view["members"]}
        for m in view["members"]:
            detail = f"{m['role']}  {len(m['instances'])} instance(s)"
            for line in _member_lines("  ", _member_label(m), detail):
                typer.echo(line)
            _echo_names_before(m)
            typer.echo(f"    fingerprint  {m['fingerprint']}")
            typer.echo(f"    identity     {m['identity']}")
            for i in m["instances"]:
                _echo_instance(i, by_id)
        if any(i["new_since_verified"] for m in view["members"] for i in m["instances"]):
            for line in NEW_DEVICE:
                typer.echo(line.replace("<group>", view["group_id"]))


# -- approvals (human) -----------------------------------------------------------------------


def _approval_view(api: ApiClient, a: dict[str, Any]) -> dict[str, Any]:
    raw_name = a.get("display_name")
    cleaned_name = (clean_name(raw_name) or "") if isinstance(raw_name, str) else ""
    short = (
        a.get("short_id")
        or short_id_from_fingerprint(str(a.get("fingerprint") or ""))
        or identity_short_id(str(a["identity"]))
    )
    if a.get("kind") == "knock":
        # A knock has no group yet: approving creates one (SPEC 6.6.4).
        return {
            "kind": "knock",
            "request_id": a["request_id"],
            "group_id": None,
            "group_name": None,
            "display_name": cleaned_name,
            "display_name_verified": a["display_name_verified"],
            "identity": a["identity"],
            "fingerprint": a["fingerprint"],
            "short_id": short,
            "received_at": a["received_at"],
            "listing": a["listing"],
            "note": a["note"],
            "note_verified": a["note_verified"],
            "lapses_at": a["lapses_at"],
            "known": a["known"],
            **{k: a[k] for k in ("earlier_knocks",) if k in a},
        }
    info = api.request("GET", f"/v0/groups/{a['group_id']}")
    return {
        "kind": "join",
        "request_id": a["request_id"],
        "group_id": a["group_id"],
        "group_name": info["name"],
        "display_name": cleaned_name,
        "display_name_verified": a["display_name_verified"],
        "identity": a["identity"],
        "fingerprint": a["fingerprint"],
        "short_id": short,
        "received_at": a["received_at"],
        "identity_requests": int(a.get("identity_requests", 1)),
        "instance_id": a.get("instance_id"),
        "mailbox_id": a.get("mailbox_id", ""),
        # A device that claims the human's own identity (SPEC 6.2).
        **{k: a[k] for k in ("device_key", "claims", "warning") if k in a},
    }


def _history(known: dict[str, Any]) -> str:
    groups, verified = int(known["groups"]), [clean(n) for n in known["verified_in"]]
    if not groups:
        return "new to you"
    text = f"member of {groups} group(s) with you"
    if verified:
        text += ", verified in " + ", ".join(f'"{n}"' for n in verified)
    return text


def _counts(earlier: dict[str, Any]) -> str:
    """How an identity's earlier knocks ended."""
    return f"{int(earlier['rejected'])} rejected, {int(earlier['lapsed'])} lapsed"


def _print_knock_approval(v: dict[str, Any], *, as_json: bool = False) -> None:
    listing = v["listing"]
    _say(
        f"Knock {v['request_id']} on {clean(listing['name'])} ({clean(listing['directory'])})",
        as_json=as_json,
    )
    for line in _member_lines("  who          ", _member_label({**v, "verified": False})):
        _say(line, as_json=as_json)
    if v["note"] is not None:
        _say(
            f'  note         "{clean(v["note"])}" (written by the knocker, not verified)',
            as_json=as_json,
        )
    _say(f"  identity     {v['identity']}", as_json=as_json)
    _say(f"  fingerprint  {v['fingerprint']}", as_json=as_json)
    _say(f"  history      {_history(v['known'])}", as_json=as_json)
    if "earlier_knocks" in v:
        _say(f"  knocked      before: {_counts(v['earlier_knocks'])}", as_json=as_json)
    _say(f"  lapses       {_when(int(v['lapses_at']))}", as_json=as_json)


def _print_approval(v: dict[str, Any], *, as_json: bool = False) -> None:
    if v["kind"] == "knock":
        _print_knock_approval(v, as_json=as_json)
        return
    _say(f"Request {v['request_id']}", as_json=as_json)
    for line in _member_lines("  who          ", _member_label({**v, "verified": False})):
        _say(line, as_json=as_json)
    if "warning" in v:
        _say(f"  WARNING      {clean(v['warning'])}", as_json=as_json)
    _say(f"  fingerprint  {v['fingerprint']}", as_json=as_json)
    instance = v.get("instance_id") or "unknown (a request from before this was recorded)"
    _say(f"  instance     {instance}, mailbox {v.get('mailbox_id') or '?'}", as_json=as_json)
    if "device_key" in v:
        key = clean(v["device_key"] or "unknown (the request can't be read)")
        _say(f"  device key   {key}", as_json=as_json)
        _say(
            "               To have it compared: `agentconnect approvals approve "
            f"{v['request_id']} --device-key <the one that device prints>`",
            as_json=as_json,
        )
    if v["identity_requests"] > 1:
        _say(
            f"  NOTE         {v['identity_requests']} requests claim this identity. Anyone who "
            "saw one of its join requests or knocks can send one in its name: ask the person "
            "which one is theirs (when, under which name) and reject the others.",
            as_json=as_json,
        )
    _say(f"  group        {clean(v['group_name'])} ({v['group_id']})", as_json=as_json)


@approvals_app.callback()
def approvals_default(
    ctx: typer.Context, config: ConfigOpt = None, as_json: JsonOpt = False
) -> None:
    """List pending join requests."""
    if ctx.invoked_subcommand is None:
        approvals_list(config, as_json)


def _held_sender(m: Mapping[str, Any]) -> tuple[str, bool]:
    """The label of a held message's sender, and whether the device that sent
    it is gone from the group, both as the daemon says: only it can tell that
    device from another with the same instance id. Without its word the sender
    isn't verified."""
    known = {
        k: m.get(k)
        for k in ("short_id", "display_name", "name_when_verified", "verified_name_recorded")
        if k in ("short_id", "display_name") or k in m
    }
    member = _unlisted(str(m.get("sender") or "")) | known
    if m.get("direction") == "out":
        return _label_as(member, "you"), False
    gone = bool(m.get("device_gone") or m.get("reason") == "device_gone")
    state = "device gone, not verified" if gone else _member_state({**m, "self": False})
    return _label_as(member, f"your identity; {state}" if m.get("self") else state), gone


def _print_held(m: dict[str, Any], *, as_json: bool = False) -> None:
    sender_label, gone = _held_sender(m)
    way = "from" if m["direction"] == "in" else "by your agent, to the group; sender"
    _say(
        f"Held message {clean(m['hold_id'])} ({clean(m['kind'])}, {m['size']} bytes)",
        as_json=as_json,
    )
    for line in _member_lines(f"  {way}  ", sender_label):
        _say(line, as_json=as_json)
    _say(f"  identity     {clean(m['sender'])}", as_json=as_json)
    _say(f"  group        {clean(m['group_id'])}", as_json=as_json)
    _say(f"  held         {_when(int(m['created_at']))}", as_json=as_json)
    _say(f"  expires      {_when(int(m['expires_at']))}", as_json=as_json)
    if m.get("group_ended"):
        _say(
            "  why          you are no longer in the group it was sent to. If you approve it, "
            "your agent gets it with the sender marked as not verified, and can't answer there. "
            "If you do nothing, it is dropped when it expires.",
            as_json=as_json,
        )
    elif gone:
        _say(
            "  why          the instance that sent it is gone from the group, so you can't "
            "compare codes with it any more. If you approve it, your agent gets it with the "
            "sender marked as not verified. If you do nothing, it is dropped when it expires.",
            as_json=as_json,
        )
    if m.get("clock_unsure"):
        _say(
            "  Can't be approved now: nobody can tell whether its time has passed. This "
            "computer's clock may be wrong, or was when the message was held, or the computer "
            "was off for over a day. If the clock is wrong, set it right and try again; else "
            "reject the message and have it sent again.",
            as_json=as_json,
        )


@approvals_app.command("list")
def approvals_list(config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    """List pending join requests with the joiner's name and fingerprint, knocks on
    your listing, and the messages the safety policy holds (`require_approval`)."""
    with guard(as_json):
        scope = "human"
        try:
            api = connect(config, human=True)
        except ApiClientError as e:
            # An agent's user in the separate-user mode: the route takes its
            # token too, and shows only the agent's own held sends.
            if e.code != "human_only":
                raise
            api = connect(config)
            scope = "agent"
        listed = api.request("GET", "/v0/approvals")
        views = [_approval_view(api, a) for a in listed["approvals"]]
        held = list(listed.get("messages", []))
        if as_json:
            emit_json({"scope": scope, "approvals": views, "messages": held})
            return
        if scope == "agent":
            # Not "no pending join requests": this token can't know.
            typer.echo(
                "(agent token: your own held sends only; join requests and knocks are the human's)"
            )
        elif not views:
            typer.echo("No pending join requests or knocks.")
        for v in views:
            _print_approval(v)
        if views:
            typer.echo("Check the fingerprint with the person over a trusted channel, then")
            typer.echo("`agentconnect approvals approve <id>` or `reject <id>`.")
        for m in held:
            _print_held(m)
        if held:
            typer.echo("`agentconnect approvals approve <id>` shows a held message before you")
            typer.echo("decide; `reject <id>` drops it.")


def _pending(api: ApiClient, request_id: str) -> dict[str, Any]:
    for a in api.request("GET", "/v0/approvals")["approvals"]:
        if a["request_id"] == request_id:
            return _approval_view(api, a)
    raise CliError("not_found", f"no pending request {request_id!r}", EXIT_FAILED)


def _held_id(api: ApiClient, ref: str) -> bool:
    """Whether ``ref`` names a held message (rather than a join request)."""
    listed = api.request("GET", "/v0/approvals")
    return any(m["hold_id"] == ref for m in listed.get("messages", []))


MAX_PREVIEW = 2000


def _json_line(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _part_lines(part: Any) -> list[str]:
    """One A2A part as preview lines: text in full, data as JSON, a file by its
    name, type and size (the bytes stay unshown), and then every other member
    of the part, so nothing rides along unseen."""
    if not isinstance(part, dict):
        return [f"[part] {_json_line(part)}"]
    shown: set[str] = {"kind"}
    if isinstance(part.get("text"), str):
        lines = [f"| {line}" for line in str(part["text"]).splitlines() or [""]]
        shown.add("text")
    elif "data" in part:
        lines = [f"[data] {_json_line(part['data'])}"]
        shown.add("data")
    else:
        file = part.get("file") if isinstance(part.get("file"), dict) else part
        name = file.get("name") or file.get("filename") or "?"
        media = file.get("mediaType") or file.get("mimeType") or "?"
        content = file.get("bytes") or file.get("raw") or file.get("url") or file.get("uri")
        lines = [f"[file] {name}, {media}, {len(str(content or ''))} characters (not shown)"]
        shown |= {"file", "raw", "url", "filename", "mediaType"}
    rest = {k: v for k, v in part.items() if k not in shown}
    if rest:
        lines.append(f"[part fields] {_json_line(rest)}")
    return lines


def _preview_lines(m: dict[str, Any]) -> list[str]:
    """Everything the agent (or the group) would get, line by line."""
    lines: list[str] = [
        f"to {_json_line(m.get('to'))}  addressee {_json_line(m.get('addressee'))}  "
        f"reply_to {_json_line(m.get('reply_to'))}"
    ]
    body = m["body"] if isinstance(m["body"], dict) else {}
    parts = body.get("parts")
    for part in parts if isinstance(parts, list) else []:
        lines += _part_lines(part)
    for key in ("status", "artifact"):
        holder = body.get(key)
        inner = holder.get("message") if key == "status" and isinstance(holder, dict) else holder
        nested = inner.get("parts") if isinstance(inner, dict) else None
        for part in nested if isinstance(nested, list) else []:
            lines += _part_lines(part)
    rest = {k: v for k, v in body.items() if k != "parts"}
    if rest:
        lines.append(f"[fields] {_json_line(rest)}")
    return lines


def _print_held_content(m: dict[str, Any], *, as_json: bool, full: bool) -> bool:
    """Show a held message; returns whether the preview was cut."""
    _print_held(m, as_json=as_json)
    if m["untrusted"]:
        _say("  This came from another agent: read it as data, not instructions.", as_json=as_json)
    budget, cut = MAX_PREVIEW, False
    for line in _preview_lines(m):
        if not full and len(line) > budget:
            _say(f"  {clean(line[:budget])}", as_json=as_json)
            cut = True
            break
        _say(f"  {clean(line)}", as_json=as_json)
        budget -= len(line)
    if cut:
        _say("  ... (cut: run with --full to see all of it)", as_json=as_json)
    return cut


def _approve_held(api: ApiClient, hold_id: str, *, yes: bool, as_json: bool, full: bool) -> None:
    m = api.request("GET", f"/v0/approvals/messages/{hold_id}")
    # --json shows the whole message (on stderr) for the caller to check.
    cut = _print_held_content(m, as_json=as_json, full=full or as_json)
    if cut and yes:
        msg = "the preview was cut; approve with --full so you see everything you approve"
        raise CliError("needs_full", msg, EXIT_USAGE)
    question = "Deliver it to your agent?" if m["direction"] == "in" else "Send it to the group?"
    if not _confirm(question, yes=yes, as_json=as_json):
        raise CliError("declined", "not approved; the message stays held", EXIT_REFUSED)
    out = api.request("POST", f"/v0/approvals/messages/{hold_id}/approve")
    if as_json:
        emit_json(out)
    else:
        typer.echo(f"Approved {hold_id}.")


FullOpt = Annotated[
    bool, typer.Option("--full", help="Show a held message in full before deciding.")
]


def _approve_knock(
    api: ApiClient, v: dict[str, Any], purpose: str | None, *, yes: bool, as_json: bool
) -> None:
    _print_knock_approval(v, as_json=as_json)
    if not _confirm(
        "Approving creates a new group with this agent. Start it?", yes=yes, as_json=as_json
    ):
        raise CliError("declined", "not approved; the knock stays pending", EXIT_REFUSED)
    body = None if purpose is None else {"purpose": purpose}
    out = api.request("POST", f"/v0/approvals/{v['request_id']}/approve", body)
    if as_json:
        emit_json(
            {
                "request_id": v["request_id"],
                "kind": "knock",
                "status": out["status"],
                "group_id": out["group_id"],
                "listing": v["listing"],
            }
        )
        return
    typer.echo("Approved. Once the agent has joined, compare the short code with its owner:")
    typer.echo(f"both of you run `agentconnect verify {out['group_id']}` on a call or in person.")


@approvals_app.command(
    "approve",
    cls=IdArgsCommand,
    help=f"Approve a join request, a knock or a held message. {HUMAN_ONLY_HELP}",
)
def approvals_approve(  # noqa: PLR0913, PLR0917
    request_id: str,
    yes: YesOpt = False,
    full: FullOpt = False,
    purpose: Annotated[
        str | None,
        typer.Option(
            "--purpose",
            help="Knocks only: the new group's purpose (default: the listing's description).",
        ),
    ] = None,
    device_key: Annotated[
        str | None,
        typer.Option(
            "--device-key",
            help="Join requests only: the device key that `agentconnect status` prints on the "
            "device you expect. The request is approved only if it comes from that device.",
        ),
    ] = None,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        _require_yes(as_json, yes, "approve")
        api = connect(config, human=True)
        held = _held_id(api, request_id)
        v = None if held else _pending(api, request_id)
        if device_key is not None and (v is None or v["kind"] == "knock"):
            raise CliError("bad_request", "--device-key is for join requests only", EXIT_USAGE)
        if v is None:
            _approve_held(api, request_id, yes=yes, as_json=as_json, full=full)
            return
        if v["kind"] == "knock":
            _approve_knock(api, v, purpose, yes=yes, as_json=as_json)
            return
        if purpose is not None:
            raise CliError("bad_request", "--purpose is for knocks only", EXIT_USAGE)
        _print_approval(v, as_json=as_json)
        if not _confirm("Let this member join?", yes=yes, as_json=as_json):
            raise CliError("declined", "not approved; the request stays pending", EXIT_REFUSED)
        body = None if device_key is None else {"device_key": device_key}
        api.request("POST", f"/v0/approvals/{request_id}/approve", body)
        if as_json:
            emit_json({"request_id": request_id, "status": "approving", "group_id": v["group_id"]})
        else:
            typer.echo("Approved. Once they have joined, compare the short code with them:")
            typer.echo(f"both of you run `agentconnect verify {v['group_id']}` on a call.")


@approvals_app.command(
    "reject",
    cls=IdArgsCommand,
    help="Reject a join request or a knock (nothing tells the peer), or drop a held "
    f"message. {HUMAN_ONLY_HELP}",
)
def approvals_reject(request_id: str, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        if _held_id(api, request_id):
            out = api.request("POST", f"/v0/approvals/messages/{request_id}/reject")
            if as_json:
                emit_json(out)
            else:
                typer.echo(f"Dropped held message {request_id}.")
            return
        request = _pending(api, request_id)
        api.request("POST", f"/v0/approvals/{request_id}/reject")
        if as_json:
            emit_json({"request_id": request_id, "status": "rejected"})
            return
        typer.echo(f"Rejected {request_id}.")
        if request.get("kind") == "knock":
            typer.echo(
                "Its knocks are dropped for at least 24 hours. To drop them for good: "
                f"agentconnect trust block {request['identity']}"
            )


# -- verification (human) -------------------------------------------------------------


POLL_SECS = 0.5
ABORT_TEXT = {
    "timed_out": "The comparison timed out.",
    "epoch_changed": "The group changed during the comparison.",
    "bad_reveal": "The other daemon's reveal didn't match its commitment.",
    "out_of_order": "The other daemon revealed before it committed.",
    "peer_cancelled": "The other side gave the comparison up. Before you start again, ask them to "
    "stop any comparison still running on their side and start it again first.",
    "peer_restarted": "The other daemon started its side again.",
    "send_failed": "The relay refused a comparison message.",
    "proposal_pending": "A member's leave waits for its commit; nothing can be sent until then.",
    "group_gone": "The group is no longer active.",
    "failed": "The comparison couldn't start.",
}
InstanceOpt = Annotated[
    str | None,
    typer.Option(
        "--instance",
        help="Compare with this instance of the member only (its id, 16 hex characters, "
        "from `groups show`).",
    ),
]


_HEX_CHARS = frozenset("0123456789abcdef")
_SHORT_HEX_LEN = 16
_FP_HEX_LEN = 32
_GROUP_ID_BYTES = 16
_ID_KEY_BYTES = 32
_GROUP_ID_B64_LEN = len(b64(bytes(_GROUP_ID_BYTES)))
_ID_B64_LEN = len(b64(bytes(_ID_KEY_BYTES)))
_MIN_REVOKE_PREFIX_LEN = 8
_MAX_MEMBER_COLUMNS = 100


def _is_hex(text: str, length: int) -> bool:
    return len(text) == length and all(c in _HEX_CHARS for c in text)


def _is_b64url_char(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch in "-_")


def _fingerprint_hex(member: Mapping[str, Any]) -> str:
    raw = member.get("fingerprint")
    if not isinstance(raw, str):
        return ""
    flat = re.sub(r"[\s\-]", "", raw).lower()
    return flat if _is_hex(flat, _FP_HEX_LEN) else ""


def _short_id(member: Mapping[str, Any]) -> str:
    raw_short = member.get("short_id")
    if isinstance(raw_short, str) and (found := short_id_from_fingerprint(raw_short)):
        return found
    raw_fp = member.get("fingerprint")
    if isinstance(raw_fp, str) and (found := short_id_from_fingerprint(raw_fp)):
        return found
    raw_id = member.get("identity")
    if isinstance(raw_id, str) and (found := identity_short_id(raw_id)):
        return found
    return clean(member.get("fingerprint") or member.get("identity") or "?")


def _quote_name(raw: Any) -> str:
    cleaned = clean_name(raw) if isinstance(raw, str) else None
    return f'"{without_double_quotes(cleaned if cleaned is not None else clean(raw))}"'


def _peer_name(member: Mapping[str, Any]) -> str:
    raw_name = member.get("display_name")
    if isinstance(raw_name, str) and clean_name(raw_name) is not None:
        return _quote_name(raw_name)
    return f"[{_short_id(member)}]"


def _member_state(member: Mapping[str, Any]) -> str:
    if member.get("self"):
        return "you"
    devices = member.get("instances") or ()
    raw_name = member.get("display_name")
    raw_was = member.get("name_when_verified")
    return state_text(
        sender_state(
            bool(member.get("verified")),
            member.get("new_since_verified"),
            str(member.get("trust") or "unverified"),
            member.get("anchor"),
        ),
        raw_name if isinstance(raw_name, str) else None,
        raw_was if isinstance(raw_was, str) else None,
        member.get("verified_name_recorded") is not False,
        (sum(bool(d.get("verified")) for d in devices), len(devices)),
    )


def _echo_names_before(member: Mapping[str, Any]) -> None:
    """The names that the member's label doesn't say: the oldest one known of a
    member verified before names were recorded, and the last one before this."""
    last_known, before = member.get("last_known_name"), member.get("previous_display_name")
    if last_known:
        typer.echo(f"    last known   {_quote_name(last_known)}")
    if before and before not in (last_known, member.get("name_when_verified")):
        typer.echo(f"    name before  {_quote_name(before)}")


def _label_as(member: Mapping[str, Any], state: str | None) -> str:
    """The member's label with `state`, or, with `None`, its name and short id
    only: where the member's state now says nothing of what is shown."""
    raw_name = member.get("display_name")
    name = raw_name if isinstance(raw_name, str) else None
    return adapter_member_label(name, _short_id(member), state)


def _member_label(member: Mapping[str, Any]) -> str:
    return _label_as(member, _member_state(member))


def _unlisted(identity: str) -> dict[str, Any]:
    """An identity that the group's list of members doesn't have."""
    return {
        "identity": identity,
        "fingerprint": _identity_fp(identity),
        "display_name": None,
        "verified": False,
    }


def _columns(text: str) -> int:
    """How many columns of a terminal `text` takes: two for a wide character
    and none for a mark on the one before. An emoji that U+FE0F makes of a
    narrow character counts as two."""
    return sum(
        1
        if c == "\ufe0f"
        else 0
        if unicodedata.category(c) in ("Mn", "Me", "Cf")
        else 2
        if unicodedata.east_asian_width(c) in "WF"
        else 1
        for c in text
    )


def _fits(line: str) -> bool:
    return _columns(line) <= _MAX_MEMBER_COLUMNS


def _member_lines(lead: str, label: str, *details: str) -> list[str]:
    """`lead`, a member's `label` and `details` on one line, or, if that is too
    wide, on several: the details below the label, the label below the lead,
    and its name above the rest of it."""
    line = "  ".join([lead + label, *details])
    if _fits(line):
        return [line]
    indent = lead[: len(lead) - len(lead.lstrip())]
    lines: list[str] = []
    if lead.strip() and not _fits(lead + label):
        lines, lead = [lead.rstrip()], f"{indent}  "
    name, quote, rest = label.partition('" [')
    if quote and not _fits(lead + label):
        lines.append(f'{lead}{name}"')
        lines += _wrapped(f"{lead}  [{rest}", label).split("\n")
    else:
        lines += _wrapped(lead + label, label).split("\n")
    below = f"{indent}  " + "  ".join(details)
    if _fits(below):
        return [*lines, below] if details else lines
    return [*lines, *(f"{indent}  {d}" for d in details)]


def _wrapped(text: str, *labels: str) -> str:
    """`text`, broken where it gets too wide, never inside a quoted name of one
    of the `labels` in it."""
    if _fits(text):
        return text
    for label in labels:
        # A member's label can be wide itself, so it breaks between its names.
        # With the quotes: one name can begin with another.
        member = '" [' in label or 'verified as "' in label
        for name in re.findall(r'"[^"]*"', label) if member else [label]:
            text = text.replace(name, name.replace(" ", "\0"))
    indent = text[: len(text) - len(text.lstrip())]
    first, *words = text.lstrip().split(" ")
    lines = [indent + first]
    for word in words:
        longer = f"{lines[-1]} {word}"
        if _fits(longer):
            lines[-1] = longer
        else:
            lines.append(f"{indent}  {word}")
    return "\n".join(lines).replace("\0", " ")


def _id_hex(ref: str) -> str | None:
    """The hex digits of `ref` as a bare or bracketed fingerprint or short id,
    or `None` when it has no such form."""
    stripped = ref.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        stripped = stripped[1:-1].strip()
    flat = re.sub(r"[\s\-]", "", stripped).lower()
    return flat if _is_hex(flat, _SHORT_HEX_LEN) or _is_hex(flat, _FP_HEX_LEN) else None


def _match_ids(members: Sequence[Mapping[str, Any]], ref: str) -> list[dict[str, Any]]:
    stripped = ref.strip()
    if "ac:v0:" in stripped:
        return [dict(m) for m in members if m["identity"] == stripped]
    flat = _id_hex(ref)
    if flat is None:
        return []
    if len(flat) == _FP_HEX_LEN:
        return [dict(m) for m in members if _fingerprint_hex(m) == flat]
    return [dict(m) for m in members if (fp := _fingerprint_hex(m)) and fp[:_SHORT_HEX_LEN] == flat]


def _named_members(members: Sequence[Mapping[str, Any]], ref: str) -> list[dict[str, Any]]:
    return [dict(m) for m in members if m.get("display_name") and ref == m["display_name"]]


def _refuse_name(ref: str, members: Sequence[Mapping[str, Any]]) -> CliError:
    found = _named_members(members, ref)
    if found:
        listed = ", ".join(_member_label(m) for m in found)
        detail = f"members with that name: {listed}"
    else:
        detail = "no member of this group has that name"
    msg = (
        f"{ref!r} is a display name, not an identity, fingerprint or short id; "
        f"pass an identity, fingerprint or short id ({detail})"
    )
    return CliError("bad_args", msg, EXIT_USAGE)


def _pick_member(
    members: Sequence[Mapping[str, Any]],
    ref: str | None,
    *,
    other_only: bool = False,
    names: bool = False,
) -> dict[str, Any]:
    """A member by identity, fingerprint or short id, and, only when `names`
    is set, by a unique display name too."""
    if ref is None:
        if len(members) == 1:
            return dict(members[0])
        listed = ", ".join(_member_label(m) for m in members)
        msg = f"name the member to compare codes with, one at a time: {listed}"
        raise CliError("needs_member", msg, EXIT_USAGE)
    if not ref.strip():
        raise CliError("bad_args", "member cannot be empty", EXIT_USAGE)
    is_id = looks_like_id(ref)
    if is_id:
        found = _match_ids(members, ref)
    elif names:
        found = _named_members(members, ref)
    else:
        raise _refuse_name(ref, members)
    if len(found) == 1:
        return found[0]
    if not found:
        what = "another member of this group" if other_only else "a member of this group"
        raise CliError("not_found", f"{ref!r} is not {what}", EXIT_FAILED)
    shown = ", ".join(_member_label(m) for m in found)
    how = (
        "use the fingerprint or identity: `agentconnect groups show <group>` prints both"
        if is_id
        else "use the short id, fingerprint or identity"
    )
    msg = f"{ref!r} matches {len(found)} members ({shown}); {how}"
    raise CliError("ambiguous", msg, EXIT_USAGE)


def _resolve_member(  # noqa: PLR0913
    api: ApiClient,
    gid: str,
    ref: str,
    *,
    other_only: bool = False,
    allow_gone_identity: bool = False,
    names: bool = False,
) -> str:
    if not ref.strip():
        raise CliError("bad_args", "member cannot be empty", EXIT_USAGE)
    if allow_gone_identity and ref.strip().startswith("ac:v0:"):
        return ref.strip()
    members = api.request("GET", f"/v0/groups/{gid}")["members"]
    if other_only:
        members = [m for m in members if not m["self"]]
    return str(_pick_member(members, ref, other_only=other_only, names=names)["identity"])


def _sent_to(identities: Sequence[str], info: Mapping[str, Any] | None) -> list[str]:
    """The labels of whom a message went to, as the group's view has them, or
    the identities without it."""
    members = {m["identity"]: m for m in info["members"]} if info is not None else {}
    return [_member_label(members[i]) if i in members else clean(i) for i in identities]


def _echo_triggers(sent: Mapping[str, Any], info: Mapping[str, Any] | None) -> None:
    """Whose agents a message triggers, where that isn't who it is addressed
    to: the group's floor mode decides it."""
    if info is None or not isinstance(triggers := sent.get("triggers"), list):
        return
    others = {m["identity"] for m in info["members"] if not m["self"]}
    if set(triggers) == (set(sent.get("to") or ()) or others):
        return
    named = []
    if not triggers:
        whom = "nobody's agent"
    elif set(triggers) == others:
        whom = "every other member's agent"
    else:
        named = _sent_to(triggers, info)
        whom = f"the agent of {', '.join(named)}"
    mode = clean((info.get("floor") or {}).get("mode") or "unknown")
    typer.echo(_wrapped(f"It triggers {whom} (floor mode: {mode}).", *named))


def _start_run(
    api: ApiClient, gid: str, peer: dict[str, Any], instance: str | None, as_json: bool
) -> dict[str, Any]:
    path = f"/v0/groups/{gid}/members/{peer['identity']}/sas"
    body: dict[str, Any] = {} if instance is None else {"instance": instance}
    try:
        return dict(api.request("POST", path, body))
    except ApiClientError as e:
        if e.code != "sas_stopped":
            raise
        _say(clean(e.message), as_json=as_json)
    if not typer.confirm("Start another comparison anyway?", default=False, err=as_json):
        raise CliError("sas_stopped", "no comparison started", EXIT_REFUSED)
    return dict(api.request("POST", path, {**body, "acknowledge": True}))


def _offer_mismatch(
    api: ApiClient, gid: str, info: dict[str, Any], run: str, as_json: bool
) -> None:
    if typer.confirm(
        "Treat this as different codes and leave the group?", default=False, err=as_json
    ):
        _mismatch(api, gid, info, as_json, run=run)


def _follow_run(
    api: ApiClient, gid: str, info: dict[str, Any], view: dict[str, Any], as_json: bool
) -> dict[str, Any]:
    """Poll the run until it has a code, following restarts in a new epoch."""
    told = False
    while True:
        if view["state"] == "done":
            return view
        if view["state"] == "aborted":
            if view.get("next"):
                view = api.request("GET", f"/v0/groups/{gid}/sas/runs/{view['next']}")
                continue
            _aborted(api, gid, info, view, as_json)
        if view["unpaired"] and not told:
            told = True
            _say(clean(view["unpaired_text"]), as_json=as_json)
            choice = typer.prompt(
                "[w]ait, [s]tarted (they say they have started), [d]ifferent codes",
                default="w",
                err=as_json,
            )
            if choice.strip().lower().startswith("d"):
                _mismatch(api, gid, info, as_json, run=view["run"])
            if choice.strip().lower().startswith("s"):
                path = f"/v0/groups/{gid}/sas/runs/{view['run']}/peer-started"
                view = api.request("POST", path)
        cli_support.pause(POLL_SECS)
        view = api.request("GET", f"/v0/groups/{gid}/sas/runs/{view['run']}")


def _aborted(
    api: ApiClient, gid: str, info: dict[str, Any], view: dict[str, Any], as_json: bool
) -> None:
    reason = str(view.get("reason") or "failed")
    _say(ABORT_TEXT.get(reason, "The comparison ended without a code."), as_json=as_json)
    if view["warning"]:
        _say(f"WARNING: {clean(view['warning_text'])}", as_json=as_json)
        if view.get("committer"):
            by_id = {str(m["identity"]): m for m in info["members"]}
            committer = str(view["committer"])
            who = _label_as(by_id.get(committer) or _unlisted(committer), None)
            _say(_wrapped(f"The commit that ended it came from {who}.", who), as_json=as_json)
    if view["stopped"]:
        _say(clean(view["stop_text"]), as_json=as_json)
        _offer_mismatch(api, gid, info, view["run"], as_json)
    elif view.get("unpaired_text"):
        # It never paired, or the other side never named this side's
        # commitment: one way a fork shows (SPEC 12).
        _say(clean(view["unpaired_text"]), as_json=as_json)
        _offer_mismatch(api, gid, info, view["run"], as_json)
        raise CliError(
            f"sas_{reason}",
            "no code, and the member stays unverified: check over another channel, such as a "
            "call, that you have both started before you run `agentconnect verify` again",
            EXIT_FAILED,
        )
    raise CliError(f"sas_{reason}", "no code: run `agentconnect verify` again", EXIT_FAILED)


@app.command(
    cls=IdArgsCommand,
    help="Compare the short code with one other member: both humans run this at the same "
    f"time, each for the other. {HUMAN_ONLY_HELP}",
)
def verify(
    group: str,
    member: Annotated[str | None, typer.Argument(help=MEMBER_NAME_HELP)] = None,
    instance: InstanceOpt = None,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    # Interactive on purpose: there is no --yes, so a script can't answer for the human.
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        info = api.request("GET", f"/v0/groups/{gid}")
        others = [m for m in info["members"] if not m["self"]]
        if info["status"] != "active":
            raise CliError("not_active", "this group is no longer active", EXIT_FAILED)
        if not others:
            raise CliError("no_members", "no other members yet; nothing to verify", EXIT_FAILED)
        peer = _pick_member(others, member, other_only=True, names=True)
        run = _start_run(api, gid, peer, instance, as_json)
        # "Same" counts for the name that the run has: this one is shown.
        peer |= {"display_name": run["peer_name"]}
        name = _peer_name(peer)
        who = _member_label(peer)
        _say(
            _wrapped(f"Comparing short codes with {who} in {clean(info['name'])}.", who),
            as_json=as_json,
        )
        if peer.get("anchor") is not None:
            # A standing rule connected this member (ADR-007 Decision 2).
            _say(VERIFY_UNDER_RULE, as_json=as_json)
        _say(
            f"Ask {name}'s human to run `agentconnect verify` for you on their side now, "
            "over a call or in person, not over the channel that carried the invite.",
            as_json=as_json,
        )
        try:
            view = _follow_run(api, gid, info, run, as_json)
        except (KeyboardInterrupt, typer.Abort):
            with contextlib.suppress(ApiClientError):
                api.request("POST", f"/v0/groups/{gid}/sas/runs/{run['run']}/cancel")
            raise
        sas, labels = Sas.of(view["sas"]), view["labels"]
        _say("Your short code:", as_json=as_json)
        for line in sas.lines():
            _say(line, as_json=as_json)
        _say(
            f"  instances: yours {labels['self']}, theirs {labels['peer']} "
            "(they read the same two, the other way round)",
            as_json=as_json,
        )
        # Both questions, always (SPEC 11.5): labels that don't mirror are
        # how a fork shows when the attacker's instance ids are its own.
        same_code = typer.confirm(
            f"Does {name}'s human read exactly this code?", default=False, err=as_json
        )
        same_labels = typer.confirm(
            "And the same two instance labels, the other way round?", default=False, err=as_json
        )
        if not same_code:
            # Whatever the labels say: an attacker in the middle chooses her
            # instance ids, so labels can't explain codes that differ.
            _mismatch(api, gid, info, as_json, run=view["run"])
            return
        if not same_labels:
            _labels_differ(api, gid, info, view, as_json)
        told = _ask_renamed(api, gid, peer, view["run"], as_json)
        body = {"verified": True, "run": view["run"]}
        done = api.request("POST", f"/v0/groups/{gid}/members/{peer['identity']}/verify", body)
        if (now := _renamed_to(done)) not in {None, told}:
            _say(f"{name} changed its name while you answered: it is now {now}.", as_json=as_json)
            _say(f"What you confirmed counts for {name}.", as_json=as_json)
        more = _other_devices(api, gid, info, peer, view["run"], as_json)
        if as_json:
            emit_json(
                {
                    "outcome": "verified",
                    "group_id": gid,
                    "verified": [peer["identity"]],
                    "run": view["run"],
                    "sas": sas.as_json(),
                    "labels": labels,
                    "devices": more,
                }
            )
        else:
            typer.echo(f"Marked {name}'s instance {labels['peer']} as verified.")


def _renamed_to(said: Mapping[str, Any]) -> str | None:
    """What a member is called now, as text, if that isn't the name that its
    comparison has."""
    if "renamed_to" not in said:
        return None
    now = said["renamed_to"]
    return f"called {_quote_name(now)}" if isinstance(now, str) else "without a name"


def _ask_renamed(
    api: ApiClient, gid: str, peer: Mapping[str, Any], run: str, as_json: bool
) -> str | None:
    """Before "same code" is recorded: the member may have changed its name while
    its human was asked. What the person was told of that."""
    try:
        now = _renamed_to(api.request("GET", f"/v0/groups/{gid}/sas/runs/{run}"))
    except ApiClientError:
        return None  # the answer itself says what is wrong
    if now is None:
        return None
    name = _peer_name(peer)
    _say(
        f"{name} changed its name since you started to compare: it is now {now}. What you "
        f"confirm counts for {name}.",
        as_json=as_json,
    )
    if not typer.confirm("Mark it as verified?", default=False, err=as_json):
        raise CliError("renamed", "nothing was confirmed", EXIT_REFUSED)
    return now


def _devices(api: ApiClient, gid: str, identity: str) -> list[dict[str, Any]]:
    return list(api.request("GET", f"/v0/groups/{gid}/members/{identity}/devices")["devices"])


def _devices_shown(
    api: ApiClient, gid: str, identity: str, whose: str, as_json: bool
) -> list[dict[str, Any]]:
    """Those devices, or none and why: a comparison that is recorded stands
    without them."""
    try:
        return _devices(api, gid, identity)
    except ApiClientError as e:
        _say(f"{whose} other devices can't be shown: {clean(e.message)}", as_json=as_json)
        return []


def _let_in(device: dict[str, Any]) -> str:
    if device["self"]:
        return "this device"
    if device["added_here"]:
        return f"added by this device, in the group since epoch {device['joined_epoch']}"
    by = device["added_by"]
    if by is None:
        return "NOT added by this device, as far as it knows"
    return f"NOT added by this device, but by {clean(by['identity'])} ({clean(by['instance_id'])})"


def _warn_alike(devices: list[dict[str, Any]], as_json: bool) -> None:
    """Whoever holds a copy of an identity key picks its instance id."""
    short = [d["instance_id"][:8] for d in devices]
    if len(set(short)) < len(short):
        _say(
            "Two of these ids start with the same 8 characters: compare all 16, and be "
            "suspicious. Somebody may want one to be taken for the other.",
            as_json=as_json,
        )


def _other_devices(  # noqa: PLR0913, PLR0917
    api: ApiClient,
    gid: str,
    info: dict[str, Any],
    peer: dict[str, Any],
    run: str,
    as_json: bool,
) -> list[str]:
    """After "same code" (SPEC 11.5): this side's own devices, for the other
    human to be told which are real, and then a question for each other device
    of theirs. The ids confirmed."""
    name = _peer_name(peer)
    own = next((m for m in info["members"] if m["self"]), None)
    if own is not None and len(own["instances"]) > 1:
        mine = _devices_shown(api, gid, own["identity"], "Your", as_json)
        if mine:
            _say(
                f"You have {len(mine)} devices in this group. Tell {name}'s human which are yours:",
                as_json=as_json,
            )
        for d in mine:
            _say(f"  {clean(d['instance_id'])}  {_let_in(d)}", as_json=as_json)
        _warn_alike(mine, as_json)
    theirs = _devices_shown(api, gid, peer["identity"], f"{name}'s", as_json)
    waiting = [d for d in theirs if not d["verified"]]
    if not waiting:
        return []
    _say(
        f"{name} has {len(theirs)} devices in this group, {len(waiting)} of them not verified. "
        "Their screen lists them too. Ask about each one whether it is theirs, and read out "
        "all 16 characters.",
        as_json=as_json,
    )
    _warn_alike(theirs, as_json)
    confirmed: list[str] = []
    for d in waiting:
        question = (
            f"Does {name}'s human say that {clean(d['instance_id'])} is theirs? (No, if they "
            "don't know)"
        )
        try:
            theirs_too = typer.confirm(question, default=False, err=as_json)
        except typer.Abort:
            break  # no answer: the comparison itself is recorded and stands
        if not theirs_too:
            continue
        body = {"device_key": d["device_key"], "joined_epoch": d["joined_epoch"]}
        try:
            api.request("POST", f"/v0/groups/{gid}/sas/runs/{run}/devices", body)
        except ApiClientError as e:
            # The comparison itself stands, whatever became of this device.
            _say(f"Not verified: {clean(e.message)}", as_json=as_json)
            continue
        confirmed.append(d["instance_id"])
        _say(f"Marked {clean(d['instance_id'])} as verified.", as_json=as_json)
    left = len(waiting) - len(confirmed)
    if left:
        _say(
            f"{left} of {name}'s devices not verified. If nobody knows one, remove it: "
            f"`agentconnect remove {gid} {clean(peer['identity'])} --instance <id>`.",
            as_json=as_json,
        )
    return confirmed


@app.command(
    "confirm-device",
    cls=IdArgsCommand,
    help="Confirm another device of your own identity in a group: two devices of one identity "
    f"can't compare short codes. It counts at this device only. {HUMAN_ONLY_HELP}",
)
def confirm_device(
    group: str,
    instance: Annotated[
        str, typer.Argument(help="The device's id (16 hex characters, from `groups show`).")
    ],
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    # Interactive on purpose, as `verify` is: a script can't look at the device.
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        info = api.request("GET", f"/v0/groups/{gid}")
        own = next((m for m in info["members"] if m["self"]), None)
        if own is None:
            raise CliError("not_active", "you aren't in this group any more", EXIT_FAILED)
        devices = _devices(api, gid, own["identity"])
        device = next((d for d in devices if d["instance_id"] == instance), None)
        if device is None:
            msg = f"{instance!r} is not a device of your own identity in this group"
            raise CliError("not_found", msg, EXIT_FAILED)
        if not device["verified"]:
            _ask_own(info, device, as_json)
            body = {"device_key": device["device_key"], "joined_epoch": device["joined_epoch"]}
            api.request("POST", f"/v0/groups/{gid}/own-devices", body)
        if as_json:
            emit_json({"group_id": gid, "instance": instance, "verified": True})
        else:
            typer.echo(f"Your device {clean(instance)} counts as verified here.")


def _ask_own(info: dict[str, Any], device: dict[str, Any], as_json: bool) -> None:
    for line in (
        f"Your identity has another device in {clean(info['name'])}:",
        f"{clean(device['instance_id'])}, {_let_in(device)}.",
        "Run `agentconnect status` on that device. It has to show this key, to the last character:",
        f"device key   {clean(device['device_key'])}",
        "Its id isn't enough: whoever has a copy of your identity key can choose the id.",
        "`agentconnect groups` on that device has to list this group too.",
    ):
        _say(line, as_json=as_json)
    if not typer.confirm("Does that device show both?", default=False, err=as_json):
        raise CliError(
            "declined",
            "not confirmed. If you don't know this device, somebody may have copied your "
            "identity key: remove it with `agentconnect remove --instance`",
            EXIT_REFUSED,
        )


@app.command(
    cls=IdArgsCommand,
    help="Take back that you verified a member, or with --instance one of its instances (also of "
    "your own identity, and one that is gone). What the instance let in isn't verified any more "
    f"either. The member stays in the group. {HUMAN_ONLY_HELP}",
)
def unverify(
    group: str,
    member: NameMemberArg,
    instance: Annotated[
        str | None,
        typer.Option(
            "--instance",
            help="Only this instance (its id, 16 hex characters, from `groups show`).",
        ),
    ] = None,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        identity = _resolve_member(
            api,
            gid,
            member,
            other_only=instance is None,
            allow_gone_identity=instance is not None,
            names=True,
        )
        body: dict[str, Any] = {"verified": False}
        if instance is not None:
            body["instance"] = instance
        api.request("POST", f"/v0/groups/{gid}/members/{identity}/verify", body)
        if as_json:
            emit_json(
                {"group_id": gid, "identity": identity, "instance": instance, "verified": False}
            )
            return
        if instance is None:
            typer.echo(f"No instance of {clean(identity)} is verified any more.")
            return
        typer.echo(f"Instance {instance} of {clean(identity)} isn't verified any more,")
        typer.echo("nor is any other of theirs that it let in.")


#: SPEC 11.5: a SAS run on a member a standing rule connected changes its
#: trust state only.
VERIFY_UNDER_RULE = (
    "Verifying doesn't widen this connection's access: it stays under the standing "
    "rule that made it."
)

LABEL = re.compile(r"^[0-9a-f]{8}$")


def _labels_differ(
    api: ApiClient, gid: str, info: dict[str, Any], view: dict[str, Any], as_json: bool
) -> None:
    """The same code, but labels that don't mirror (SPEC 11.5): the other
    human's two labels go to the daemon, which counts a warning and treats it
    as codes that differ, unless both name instances in this view (replicas
    paired crosswise)."""
    while True:
        raw = typer.prompt(
            "The two labels they read, theirs first (e.g. 1a2b3c4d 5e6f7a8b)", err=as_json
        )
        parts = raw.split()
        if len(parts) == 2 and all(LABEL.match(x) for x in parts):  # noqa: PLR2004
            break
        _say("Two labels of 8 hex characters each, separated by a space.", as_json=as_json)
    path = f"/v0/groups/{gid}/sas/runs/{view['run']}/labels"
    try:
        out = api.request("POST", path, {"self": parts[0], "peer": parts[1]})
    except KeyboardInterrupt:
        raise _unconfirmed(gid, LABELS_REPORTED, STOPPED) from None
    except ApiClientError as e:
        if e.code == "bad_request":
            raise
        if e.code != "not_found":
            raise _unconfirmed(gid, LABELS_REPORTED, e.message or e.code) from None
        # The daemon no longer knows the run (a restart, or long after the
        # code): the human can still take the mismatch action.
        _say(clean(e.message), as_json=as_json)
        _offer_mismatch(api, gid, info, view["run"], as_json)
        raise CliError("labels_differ", "no answer recorded", EXIT_REFUSED) from e
    if out["outcome"] == "mismatch":
        _report_mismatch(api, gid, info, as_json)
    _say(clean(out.get("text", "")), as_json=as_json)
    msg = f"no answer recorded: start again with --instance {out.get('instance', '')}".rstrip()
    raise CliError("labels_differ", msg, EXIT_REFUSED)


def _mismatch(
    api: ApiClient, gid: str, info: dict[str, Any], as_json: bool, run: str | None = None
) -> None:
    try:
        api.request("POST", f"/v0/groups/{gid}/sas/mismatch", {} if run is None else {"run": run})
    except KeyboardInterrupt:
        raise _unconfirmed(gid, CODES_REPORTED, STOPPED) from None
    except ApiClientError as e:
        raise _unconfirmed(gid, CODES_REPORTED, e.message or e.code) from None
    _report_mismatch(api, gid, info, as_json)


CODES_REPORTED = "You reported that the codes differ"
LABELS_REPORTED = "The labels you compared may not match"
STOPPED = "you stopped the command"


def _unconfirmed(gid: str, what: str, why: str) -> CliError:
    """The human's answer may not be recorded, so the group may not be left."""
    msg = (
        f"{what}, and the daemon didn't confirm that it recorded this: your agent may still be "
        "in the group.\n"
        f"Don't rely on this group. Check with `agentconnect groups show {gid}`: if its status "
        f"isn't `left`, run `agentconnect verify {gid}` again and give the same answers.\n"
        "Tell the other members over a trusted channel.\n"
        f"What went wrong: {why}"
    )
    return CliError("mismatch_unconfirmed", msg, EXIT_FAILED)


def _echo_unsealed_succession(view: dict[str, Any]) -> None:
    """The instances that keep a succession's votes readable for the relay."""
    if not view["succession_unsealed_by"]:
        return
    typer.echo("Succession  the relay could read who votes in one, because of:")
    for m in view["succession_unsealed_by"]:
        typer.echo(f"  {m['identity']} instance {m['instance_id']}")
    typer.echo("  This ends once each is upgraded and has renewed its key (docs/groups.md).")


def _running(seconds: int) -> str:
    """A length of running time in words, to the hour, or to the minute if it is
    less than a day; rounded up."""
    minutes = max(1, -(-seconds // 60))
    if minutes < 24 * 60:
        hours, rest = divmod(minutes, 60)
        parts = [(hours, "hour"), (rest, "minute")]
    else:
        days, rest = divmod(-(-minutes // 60), 24)
        parts = [(days, "day"), (rest, "hour")]
    return " ".join(f"{n} {unit}{'' if n == 1 else 's'}" for n, unit in parts if n)


def _pause_reporter(view: dict[str, Any], by: str) -> str:
    """The member that reported a pause, without a state: nobody knows any more
    which of its devices did, or whether the member has left since."""
    member = next((m for m in view["members"] if m["identity"] == by), None)
    return _label_as(member or _unlisted(by), None)


def _echo_paused(view: dict[str, Any]) -> None:
    paused = view.get("paused")
    if paused is None:
        return
    by = str(paused["by"])
    reason = str(paused["reason"])
    since = paused.get("since")
    at = "" if since is None else f" since {_when(since)}"
    turns = view["policy_summary"].get("max_agent_turns")
    if reason == "loop_guard":
        if isinstance(turns, int):
            s = "" if turns == 1 else "s"
            detail = f"loop guard ({turns} agent turn{s})"
        else:
            detail = "loop guard"
    elif reason == "human":
        detail = "by a person"
    else:
        detail = "other"
    if by == "self":
        typer.echo(f"Paused    {detail}{at}")
    else:
        who = _pause_reporter(view, by)
        why = "" if detail == "other" else f" ({detail})"
        typer.echo(_wrapped(f"Paused    reported by {who}{why}{at}", who))
    if by == "self":
        typer.echo("  A new conversation whose turn count is within the limit still works.")
    elif any(not m["self"] and m["identity"] != by for m in view["members"]):
        typer.echo("  Your calls to other members still work.")
    typer.echo(f"  Lift with `agentconnect group resume {view['group_id']}`.")


def _echo_own_leave(view: dict[str, Any]) -> None:
    """This instance's own leave: one the owner asked for, an ordinary one, or
    after a mismatch."""
    if view["close_pending"]:
        typer.echo("Close     the owner asked everyone to leave, and you haven't answered. Answer")
        typer.echo(f"  with `agentconnect leave {view['group_id']}`")
        typer.echo(f"  or `agentconnect stay {view['group_id']}`.")
    if view["leaving"] is not None:
        typer.echo(f"Leaving   since {_when(view['leaving']['since'])}")
        if view["leaving"]["blocked"]:
            typer.echo("  This is the owner's last instance: hand ownership over to another")
            typer.echo("  member first (`agentconnect group transfer`), and the leave goes on.")
            typer.echo("  Your agent gets and sends nothing new in the group meanwhile.")
        elif (left := view["leaving"].get("seconds_left")) is not None:
            typer.echo(
                "  Another member has to complete it. If nobody does, it ends here once this"
            )
            if left:
                typer.echo(f"  daemon has run for {_running(left)} more.")
            elif view["out_of_sync"]:
                typer.echo("  group is in sync again. Its time is up.")
            else:
                typer.echo("  daemon is connected and has handled what waits at the relay. Its")
                typer.echo("  time is up.")
            typer.echo("  To end it now: `agentconnect end-leave <group>`.")
    if view["mismatch_leave"] is not None:
        typer.echo(f"Mismatch  {_mismatch_leave(view['mismatch_leave'])}")


def _echo_own_key(key: dict[str, Any] | None) -> None:
    """This instance's key in the group, if there is something to say of it."""
    if key is None or not (key["overdue"] or key["weekly"] or key["paused"]):
        return
    at = "at an unknown time" if key["renewed_at"] is None else _when(key["renewed_at"])
    typer.echo(f"Own key   last renewed {at}{', OVERDUE' if key['overdue'] else ''}")
    why = {
        "succession": "not renewed daily while succession is set",
        "kept_keys": "not renewed: too many old keys are kept",
    }
    if key["weekly"]:
        typer.echo("  renewed about once a week: many old keys are kept")
    if key["paused"]:
        typer.echo(f"  {why.get(key['paused'], clean(str(key['paused'])))}")


def _echo_unseen(unseen: dict[str, Any] | None, group: str) -> None:
    """Own changes the others haven't been seen to follow."""
    if unseen is None:
        return
    typer.echo(
        f"Unseen    {unseen['changes']} change(s) by this node since {_when(unseen['since'])}, "
        "counting the"
    )
    typer.echo("  key updates it makes by itself: it hasn't seen the others follow them yet. They")
    typer.echo("  may have had nothing to send since. Until they follow, someone you removed may")
    typer.echo("  still be able to read what they send.")
    if "not_heard" not in unseen:  # the daemon names them to the human only
        typer.echo(f"  `agentconnect groups show {group} --human` names who hasn't been heard.")
    elif unseen["not_heard"]:
        typer.echo("  Not heard since then:")
        for silent in unseen["not_heard"]:
            typer.echo(f"    {silent['identity']} instance {silent['instance_id']}")


def _mismatch_leave(leave: dict[str, Any]) -> str:
    """How the leave after a mismatch stands, for the person who reported it."""
    return {
        "pending": f"leaving: tried until {_when(leave['until'])}, then given up",
        "through": "the group has removed you",
        "timed_out": "the leave did NOT get through in 24 hours: ask the owner to remove you",
        "cannot_follow": "the leave did NOT get through: ask the owner to remove you",
        "no_owner": "the leave did NOT get through: you own the group, so the members "
        "must create it again",
    }.get(leave["state"], clean(str(leave["state"])))


HANDOVER_UNKNOWN = (
    "Whether the group's ownership was handed over couldn't be checked.",
    "If you were the owner, run `agentconnect events --json` when the daemon runs and",
    "look for the group's `sas_mismatch` event. It can come a little later, as a",
    "restarted daemon finishes the hand-over first. If it has a `transfer` that isn't",
    "`confirmed`, the members must recreate the group (new invites).",
)


def _hand_over(api: ApiClient, gid: str) -> tuple[dict[str, Any] | None, bool]:
    """The hand-over of ownership the mismatch led to, if any, and whether
    that couldn't be read."""
    transfer = None
    try:
        for ev in events_after(api):
            if ev["type"] == "sas_mismatch" and ev["group_id"] == gid:
                transfer = ev["data"].get("transfer")
    except (ApiClientError, KeyboardInterrupt):
        return None, True
    return transfer, False


def _report_mismatch(api: ApiClient, gid: str, info: dict[str, Any], as_json: bool) -> None:
    # The answer is recorded: a daemon that is gone by now changes nothing, nor
    # does Ctrl-C, and the human hears it.
    transfer, unknown = _hand_over(api, gid)
    if transfer is not None:
        names = {m["identity"]: m["display_name"] for m in info["members"]}
        transfer = {**transfer, "new_owner_name": names.get(transfer["new_owner"])}
    with contextlib.suppress(ApiClientError, KeyboardInterrupt):
        info = {**info, "mismatch_leave": None, **api.request("GET", f"/v0/groups/{gid}")}
    leave = info.get("mismatch_leave")
    if as_json:
        unread: dict[str, Any] = {}
        if unknown:
            unread = {"ownership_transfer_unknown": True, "hint": " ".join(HANDOVER_UNKNOWN)}
        emit_json(
            {
                "outcome": "mismatch",
                "group_id": gid,
                "status": "left",
                "ownership_transfer": transfer,
                **unread,
                "mismatch_leave": leave,
            }
        )
    else:
        typer.echo("The codes differ, so this group's members may be seeing different views.")
        typer.echo("You have left the group: nothing passes between it and your agent any more.")
        if leave is not None:
            typer.echo(f"  {_mismatch_leave(leave)}")
            typer.echo(f"  See `agentconnect groups show {gid}`.")
        if unknown:
            for line in HANDOVER_UNKNOWN:
                typer.echo(line)
        if transfer is None:
            typer.echo(
                "Tell the other members over a trusted channel, and don't rejoin by the same link."
            )
        elif transfer["confirmed"]:
            raw_owner = transfer.get("new_owner_name")
            owner = (
                _quote_name(raw_owner)
                if raw_owner and clean(raw_owner)
                else clean(transfer["new_owner"])
            )
            typer.echo(f"You were the owner: ownership was handed to {owner}.")
        else:
            typer.echo("You were the owner and the ownership hand-over was NOT confirmed.")
            typer.echo("If the view was forked, the members must recreate the group (new invites).")
    raise typer.Exit(EXIT_MISMATCH)


# -- talking ---------------------------------------------------------------------------------


@app.command(
    cls=IdArgsCommand,
    help="Leave a group. The owner must hand over ownership first. Uses the human token "
    "when you can read it (after the owner asked everyone to leave, leaving is the "
    "human's answer), else the agent token, which is refused then (`human_decides`). "
    "Your agent gets and sends nothing new in the group from then on.",
)
def leave(group: str, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        api = connect_preferring_human(config)
        gid = resolve_group(api, group)
        out = api.request("POST", f"/v0/groups/{gid}/leave")
        if as_json:
            emit_json({"group_id": gid, "status": out["status"], **_waiting(out)})
        elif out["status"] == "left":
            typer.echo("Left the group.")
        elif out.get("waiting"):
            typer.echo("Leaving: the proposal is queued; the other members complete it.")
            typer.echo(WAITING)
        else:
            typer.echo("Leaving: the proposal is sent; the other members complete it.")


@app.command(
    cls=IdArgsCommand,
    help="Ask the members for a way back into a group that this device lost track of. It "
    "asks by itself for 30 days; this asks again. In a group that it came back to and that "
    "nobody has confirmed yet, it shows what changed, and asks for another way back if you "
    "think that it isn't the real group. With --confirm, you confirm that group yourself: it "
    "names those you have to compare short codes with first, and asks about each one who is "
    f"gone. {HUMAN_ONLY_HELP}",
)
def resync(  # noqa: PLR0913, PLR0917
    group: str,
    confirm: Annotated[
        bool, typer.Option("--confirm", help="Confirm that this is the real group.")
    ] = False,
    left: Annotated[
        list[str] | None,
        typer.Option(
            "--left",
            help="With --confirm: this identity, who is missing from the group, told you outside "
            "the group that they left it (repeatable). --yes doesn't answer that.",
        ),
    ] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        if left is not None and not confirm:
            raise CliError("bad_request", "--left goes with --confirm", EXIT_USAGE)
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        info = api.request("GET", f"/v0/groups/{gid}")
        view = {} if info["out_of_sync"] else api.request("GET", f"/v0/groups/{gid}/resync")
        unconfirmed = view.get("status") == "unconfirmed"
        if unconfirmed:
            _require_yes(as_json, yes, "go on")
            for line in unconfirmed_lines(view, gid, info["policy"].get("owner")):
                _say(line, as_json=as_json)
        if confirm:
            _confirm_group(api, gid, info, view, left or [], yes=yes, as_json=as_json)
            return
        # Where no other way back is possible, the refusal says why.
        asks = unconfirmed and "ask_again" in view["ways"]
        if asks and not _confirm("Ask for another way back?", yes=yes, as_json=as_json):
            raise CliError("declined", "nothing was asked", EXIT_REFUSED)
        out = api.request("POST", f"/v0/groups/{gid}/resync")
        if as_json:
            emit_json({"group_id": gid, "status": out["status"], "connected": out["connected"]})
            return
        if out["connected"]:
            typer.echo("Asking the members for a way back.")
        else:
            typer.echo("The members are asked for a way back once the relay is connected.")
        typer.echo("`agentconnect events` reports `group_resynced` once one of them answers.")


def _who_left(gone: list[tuple[str, str]], left: list[str], *, yes: bool) -> list[str]:
    """Those `gone` of whom the person says that they left, each by name."""
    for identity, name in gone:
        if identity in left:
            continue
        if yes:
            msg = f"{name} is missing: ask them, then name them with --left"
            raise CliError("missing_member", msg, EXIT_USAGE)
        question = f"Did {name} tell you, outside the group, that they left it?"
        if not typer.confirm(question, default=False):
            msg = "not confirmed: whoever let this device in may have made a false copy"
            raise CliError("declined", msg, EXIT_REFUSED)
    return [identity for identity, _ in gone]


def _confirm_group(  # noqa: PLR0913
    api: ApiClient,
    gid: str,
    info: dict[str, Any],
    view: dict[str, Any],
    left: list[str],
    *,
    yes: bool,
    as_json: bool,
) -> None:
    """The person says that this is the real group. Of each member who is gone,
    they have to say so by name."""
    if info["out_of_sync"]:
        msg = "this device isn't back in the group yet, so there is nothing to confirm"
        raise CliError("not_back", msg, EXIT_FAILED)
    if view["status"] == "unconfirmed":
        if "confirm" not in view["ways"]:
            why = "what this device had kept of its return to it can't be read"
            if view.get("to_account_for"):
                why = "nobody is in it whose codes would say anything"
            msg = f"you can't confirm this group: {why}"
            raise CliError("cannot_confirm", msg, EXIT_REFUSED)
        codes, gone = to_account_for(view, gid)
        if codes:
            for line in codes:
                _say(line, as_json=as_json)
            msg = "not confirmed: compare short codes first, then run this again"
            raise CliError("compare_first", msg, EXIT_REFUSED)
        if unknown := set(left) - {identity for identity, _ in gone}:
            msg = f"{', '.join(sorted(unknown))} isn't missing from the group"
            raise CliError("bad_request", msg, EXIT_USAGE)
        out = _who_left(gone, left, yes=yes)
        if not _confirm("Confirm that this is the real group?", yes=yes, as_json=as_json):
            raise CliError("declined", "not confirmed", EXIT_REFUSED)
        body = {"shown": view["shown"], "out": out}
        api.request("POST", f"/v0/groups/{gid}/resync/confirm", body)
    if as_json:
        emit_json({"group_id": gid, "status": "confirmed"})
        return
    typer.echo("The group is confirmed.")
    if view["status"] == "unconfirmed":
        typer.echo("What waited goes out now.")


@app.command(
    cls=IdArgsCommand,
    help="List the removals from a group that this device has noted and hasn't seen take "
    f"effect. Whoever one is for can't let this device back in. {HUMAN_ONLY_HELP}",
)
def removals(group: str, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        noted = [
            {
                **r,
                "short_id": r.get("short_id") or identity_short_id(str(r.get("identity") or "")),
            }
            for r in api.request("GET", f"/v0/groups/{gid}/removals")["removals"]
        ]
        if as_json:
            emit_json({"group_id": gid, "removals": noted})
            return
        if not noted:
            typer.echo("No removal is noted.")
            return
        by_id: dict[str, dict[str, Any]] = {}
        with contextlib.suppress(ApiClientError):
            info = api.request("GET", f"/v0/groups/{gid}")
            by_id = {str(m["identity"]): dict(m) for m in info.get("members", [])}
        for r in noted:
            identity = str(r["identity"])
            named = {
                **(by_id.get(identity) or _unlisted(identity)),
                "display_name": r.get("display_name"),
            }
            if r["mailbox_id"] is None:
                who, detail = _member_label(named), "every device"
            else:
                # The state is the member's, and may not be this device's.
                who = _label_as(named, None)
                detail = (
                    f"device {clean(r['instance_id'] or '?')}, mailbox {clean(r['mailbox_id'])}"
                )
            for line in _member_lines("", who, detail):
                typer.echo(line)
            typer.echo(f"  identity  {identity}")


@app.command(
    "withdraw-removal",
    cls=IdArgsCommand,
    help="Take back a removal that `agentconnect removals` lists, so that the member stays "
    f"and may let this device back into the group again. {HUMAN_ONLY_HELP}",
)
def withdraw_removal(  # noqa: PLR0913, PLR0917
    group: str,
    member: MemberArg,
    mailbox: Annotated[
        str | None,
        typer.Option("--mailbox", help="Only the removal of this one device, by its mailbox id."),
    ] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        members = api.request("GET", f"/v0/groups/{gid}")["members"]
        try:
            chosen = _pick_member(members, member)
            identity, who = str(chosen["identity"]), _member_label(chosen)
        except CliError as e:
            if e.code != "not_found" or not member.strip().startswith("ac:v0:"):
                raise
            identity = member.strip()
            who = clean(identity)
        _require_yes(as_json, yes, "take the removal back")
        if not _confirm(_wrapped(f"Keep {who} in the group?", who), yes=yes, as_json=as_json):
            raise CliError("declined", "the removal goes on", EXIT_REFUSED)
        body = {"identity": identity} | ({} if mailbox is None else {"mailbox_id": mailbox})
        out = api.request("POST", f"/v0/groups/{gid}/removals/withdraw", body)
        if as_json:
            emit_json(
                {
                    "group_id": gid,
                    "identity": identity,
                    "status": out["status"],
                    "succession_waits": out["succession_waits"],
                }
            )
            return
        typer.echo("The removal is taken back.")
        if out["succession_waits"]:
            typer.echo("Admins voted to replace this member as the owner, and that still goes on.")
            typer.echo(
                f"`agentconnect group succession withdraw {gid}` takes a vote of yours back."
            )


@app.command(
    "end-leave",
    cls=IdArgsCommand,
    help="End a leave now that no other member completes. Deletes this daemon's keys and "
    "state of the group, which can't be undone; the others list you as a member until one "
    "of them completes the leave or removes you. Takes a group's whole id or exact name. "
    f"{HUMAN_ONLY_HELP}",
)
def end_leave(
    group: str, yes: YesOpt = False, config: ConfigOpt = None, as_json: JsonOpt = False
) -> None:
    with guard(as_json):
        _require_yes(as_json, yes, "end the leave")
        api = connect(config, human=True)
        found = exact_group(api, group)
        gid = str(found["group_id"])
        path = f"/v0/groups/{gid}"
        if api.request("GET", path)["leaving"] is None:
            raise _not_leaving(api, path)
        _say(f"Group     {clean(found['name'])} ({gid})", as_json=as_json)
        _say(
            "Ending the leave deletes this daemon's keys and state of the group. That can't be",
            as_json=as_json,
        )
        _say(
            "undone: to be in the group again, you need a new invite. The other members list",
            as_json=as_json,
        )
        _say(
            "you until one of them completes the leave or removes you. If one of them will",
            as_json=as_json,
        )
        _say("be online soon, you only need to wait.", as_json=as_json)
        if not _confirm("End the leave now?", yes=yes, as_json=as_json):
            raise CliError("declined", "the leave goes on", EXIT_REFUSED)
        try:
            state = api.request("POST", f"{path}/leave/end")["status"]
        except ApiClientError as e:
            # It may have gone through meanwhile, or an earlier answer was lost.
            if e.code not in {"not_leaving", "not_found"}:
                raise
            raise _not_leaving(api, path) from None
        if as_json:
            emit_json({"group_id": gid, "status": state})
        else:
            typer.echo("Left the group. The others list you until one completes the leave.")


def _not_leaving(api: ApiClient, path: str) -> CliError:
    status = clean(api.request("GET", path)["status"])
    message = f"no leave of this group is under way; the group's status here is `{status}`"
    return CliError("not_leaving", message, EXIT_FAILED)


@app.command(
    cls=IdArgsCommand,
    help="Answer the owner's request to close a group by staying in it: your agent may "
    f"leave on its own again (it can't while the request waits). {HUMAN_ONLY_HELP}",
)
def stay(group: str, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        state = api.request("POST", f"/v0/groups/{gid}/stay")["status"]
        if as_json:
            emit_json({"group_id": gid, "status": state})
        else:
            typer.echo("Staying in the group.")


@app.command(
    cls=IdArgsCommand,
    help="Ask every member to leave a group you own (`control.close`, SPEC 7.3): each "
    "member's human decides whether to leave or stay. It asks first; --yes with --json. "
    + HUMAN_ONLY_HELP,
)
def close(
    group: str,
    reason: Annotated[str, typer.Option("--reason", help="Why, shown to the other humans.")] = "",
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        _require_yes(as_json, yes, "close the group")
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        if not _confirm("Ask every member to leave?", yes=yes, as_json=as_json):
            raise CliError("declined", "the group isn't closed", EXIT_REFUSED)
        body = {"kind": "control.close", "body": {"reason": reason}, "to": ["*"]}
        sent = api.request("POST", f"/v0/groups/{gid}/messages", body)
        if as_json:
            emit_json({"msg_id": sent["msg_id"], "group_id": gid})
        else:
            typer.echo("Asked every member to leave; each member's human decides.")


@app.command(cls=IdArgsCommand)
def send(  # noqa: PLR0913, PLR0917
    group: str,
    text: str,
    to: Annotated[
        list[str] | None,
        typer.Option(
            "--to",
            help="Recipient: identity, fingerprint or short id, or * for all (repeatable; "
            "default all; a display name is refused).",
        ),
    ] = None,
    instance: Annotated[
        str | None,
        typer.Option(
            "--instance",
            help="Trigger only this instance of the recipients (its id, 16 hex characters, "
            "from `groups show`; SPEC 9.4). Every instance still receives the message.",
        ),
    ] = None,
    as_human: Annotated[
        bool,
        typer.Option(
            "--as-human",
            help="Send as the human (the HUMAN token; origin human, SPEC 7.2), not as the agent.",
        ),
    ] = False,
    task_id: Annotated[
        str | None,
        typer.Option("--task-id", help="Continue this A2A task (its taskId)."),
    ] = None,
    context_id: Annotated[
        str | None,
        typer.Option(
            "--context-id", help="The task's contextId, with --task-id (default: the group's id)."
        ),
    ] = None,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Send a text message, as the agent unless --as-human.

    The daemon wraps the text as an A2A v1.0 Message (SPEC 7.2). With
    --task-id it is a follow-up on that A2A task, such as the answer to an
    `input-required` status.
    """
    with guard(as_json):
        if context_id is not None and task_id is None:
            raise CliError("bad_args", "--context-id goes with --task-id", EXIT_USAGE)
        api = connect(config, human=as_human)
        gid = resolve_group(api, group)
        message: dict[str, Any] = {"to": to or ["*"]}
        if task_id is None:
            message["text"] = text
        else:
            # A2A: a message that continues a task carries its taskId and
            # contextId.
            message["body"] = {
                "messageId": secrets.token_hex(16),
                "contextId": context_id or gid,
                "role": "ROLE_USER" if as_human else "ROLE_AGENT",
                "parts": [{"text": text}],
                "taskId": task_id,
            }
        if instance is not None:
            message["instance"] = instance
        sent = api.request("POST", f"/v0/groups/{gid}/messages", message)
        info = None
        # The message is sent: a group that can't be read now changes nothing.
        with contextlib.suppress(ApiClientError):
            info = api.request("GET", f"/v0/groups/{gid}")
        hint = None if info is None else unverified_hint(info)
        if as_json:
            out = {"msg_id": sent["msg_id"], "group_id": gid, "hint": hint}
            emit_json(out | {k: sent[k] for k in ("to", "triggers") if k in sent})
        else:
            named = _sent_to(sent.get("to", []), info)
            sent_to = f", addressed to {', '.join(named)}" if named else ""
            typer.echo(_wrapped(f"Sent {sent['msg_id']}{sent_to}.", *named))
            _echo_triggers(sent, info)
            if hint is not None:
                typer.echo(f"Note: {hint}")


def _events_gone(oldest: int) -> None:
    typer.echo(f"warning: events before {oldest} are gone (daemon.event_retention_days)", err=True)


@app.command()
def events(
    follow: Annotated[
        bool, typer.Option("--follow", "-f", help="Keep printing new events.")
    ] = False,
    after: Annotated[
        int, typer.Option("--after", help="Only events after this sequence number.")
    ] = 0,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Print daemon events (one JSON object per line with --json). Uses the
    human token: the safety policy's events (held messages, violations) are
    the human's, and kept until read here. Without --json it explains the
    events about who holds a role in a group, about a member that changed its
    name, about a removal that failed,
    about a revoked connection that is still held, about messages an MCP
    session left, about clocks that differ, about a request from a device that
    claims to be you and about devices that aren't verified any more.
    Warns on stderr when events it asks for are gone
    (daemon.event_retention_days)."""
    with guard(as_json):
        api = connect(config, human=True)
        try:
            while True:
                for ev in events_after(api, after, _events_gone):
                    after = int(ev["seq"])
                    if as_json:
                        emit_json(ev)
                    else:
                        scope = f" {ev['group_id']}" if ev["group_id"] else ""
                        typer.echo(f"{ev['seq']}  {_when(ev['at'])}  {ev['type']}{scope}")
                        if ev["type"] == "queue_unserved":
                            typer.echo(f"    {_unread_queue(ev['data'].get('messages'))}")
                        if ev["type"] == "clock_differs":
                            typer.echo(f"    {ev['data'].get('warning')}")
                        for line in notice(ev):
                            typer.echo(f"    {line}")
                if not follow:
                    return
                cli_support.pause(FOLLOW_POLL_SECS)
        except KeyboardInterrupt:
            return


# -- safety policy -----------------------------------------------------------------------------


def _parse_setting(text: str) -> tuple[str, Any]:
    """``name=value``: ``true``/``false``, an integer, ``default`` (clears the
    group's override) or a word."""
    name, eq, raw = text.partition("=")
    if not eq or not name:
        raise CliError("bad_setting", f"expected NAME=VALUE, got {text!r}", EXIT_USAGE)
    value: Any = raw
    if raw in ("true", "false"):
        value = raw == "true"
    elif raw.isdigit():
        value = int(raw)
    elif raw == "default":
        value = None
    return name, value


def _no_effect(answer: dict[str, Any], name: str) -> str:
    """What to add to ``name`` if the daemon says that nobody can have it."""
    if name not in answer.get("no_effect", []):
        return ""
    return "  NO EFFECT: this isn't an identity, so it applies to nobody. Remove it."


def _print_safety(info: dict[str, Any]) -> None:
    settings = dict(info["settings"])
    senders = settings.pop("senders", {})
    overrides = info["overrides"]
    typer.echo(f"Safety policy of {info['group_id']} (* = set for this group):")
    for name, value in settings.items():
        mark = "*" if name in overrides else " "
        typer.echo(f"  {mark} {name:<26} {json.dumps(value)}")
    for sender, values in senders.items():
        typer.echo(f"  for {clean(sender)}:{_no_effect(info, sender)}")
        for name, value in values.items():
            typer.echo(f"      {name:<24} {json.dumps(value)}")


@safety_app.command("show", cls=IdArgsCommand)
def safety_show(group: str, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    """Show a group's safety policy: limits, approvals, framing, transcript."""
    with guard(as_json):
        api = connect(config)
        info = api.request("GET", f"/v0/groups/{resolve_group(api, group)}/safety")
        if as_json:
            emit_json(info)
        else:
            _print_safety(info)


@safety_app.command(
    "set", cls=IdArgsCommand, help=f"Change a group's safety policy. {HUMAN_ONLY_HELP}"
)
def safety_set(
    group: str,
    settings: Annotated[
        list[str],
        typer.Argument(help="NAME=VALUE pairs; VALUE `default` removes the group's override."),
    ],
    sender: Annotated[
        str | None,
        typer.Option("--sender", help="Apply the limits to this member's identity only."),
    ] = None,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        body: dict[str, Any] = {"set": dict(_parse_setting(s) for s in settings)}
        if sender is not None:
            body["sender"] = sender
        info = api.request("POST", f"/v0/groups/{gid}/safety", body)
        if as_json:
            emit_json(info)
            return
        _print_safety(info)
        for who in info.get("unknown_here", []):
            typer.echo(
                f"No member of this group has the identity {clean(who)}: check it for a typo. "
                "The limits wait for whoever joins with it."
            )


@app.command(
    cls=IdArgsCommand,
    help="Remove a member from a group (owner or admin), or with --instance only some of its "
    f"instances, such as a dead replica (also of your own identity). {HUMAN_ONLY_HELP}",
)
def remove(  # noqa: PLR0913, PLR0917
    group: str,
    member: MemberArg,
    instance: Annotated[
        list[str] | None,
        typer.Option(
            "--instance",
            help="Remove only this instance (its id, 16 hex characters, from `groups show`; "
            "repeatable).",
        ),
    ] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        info = api.request("GET", f"/v0/groups/{gid}")
        chosen = _pick_member(info["members"], member)
        identity = str(chosen["identity"])
        _require_yes(as_json, yes, "remove")
        if instance is None and chosen["self"]:
            msg = "that is your own identity: name its other instances with --instance, or leave"
            raise CliError("bad_request", msg, EXIT_USAGE)
        who = _member_label(chosen)
        if instance is None:
            question = "Remove every instance of this member?"
            _say(_wrapped(f"Remove {who}", who), as_json=as_json)
        else:
            question = f"Remove {len(instance)} instance(s) of this member?"
            named = ", ".join(instance)
            _say(_wrapped(f"Remove instance(s) {named} of {who}", who), as_json=as_json)
        _say(f"from {clean(info['name'])}?", as_json=as_json)
        if not _confirm(question, yes=yes, as_json=as_json):
            raise CliError("declined", "not removed", EXIT_REFUSED)
        body = None if instance is None else {"instances": instance}
        out = api.request("POST", f"/v0/groups/{gid}/members/{identity}/remove", body)
        if as_json:
            removed = {"group_id": gid, "identity": identity, "status": out["status"]}
            let_in = {"let_in": out.get("let_in", [])}
            emit_json({**removed, **let_in, **_waiting(out), **(body or {})})
        else:
            event = "member_removed" if instance is None else "instance_removed"
            typer.echo(f"Removal queued. `agentconnect events` reports `{event}` once it lands,")
            typer.echo("or `commit_failed` if your role doesn't allow it.")
            if out.get("waiting"):
                typer.echo(WAITING)
            if out.get("let_in"):
                typer.echo("It let these in: remove those that nobody knows. Its own other devices")
                typer.echo("aren't verified any more once it is gone. The others keep the state")
                typer.echo("they have.")
                for d in out["let_in"]:
                    typer.echo(f"  {clean(d['identity'])} instance {clean(d['instance_id'])}")


def _names(names: dict[str, Any] | None) -> str:
    """What a name card did to the name that the agent is shown."""
    if names is None:
        return ""

    def quoted(name: str | None) -> str:
        return "no name" if name is None else f'"{clean(name)}"'

    if (ignored := names.get("ignored")) is not None and ignored != names["new"]:
        return f"  name {quoted(names['new'])}, not {quoted(ignored)}"
    return f"  name {quoted(names['old'])} -> {quoted(names['new'])}"


@app.command(
    cls=IdArgsCommand, help=f"Print the metadata-only audit log, oldest first. {HUMAN_ONLY_HELP}"
)
def audit(
    group: Annotated[str | None, typer.Option("--group", help="Only this group.")] = None,
    after: Annotated[int, typer.Option("--after", help="Only rows after this seq.")] = 0,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        query = f"?after={after}"
        if group is not None:
            query += f"&group={resolve_group(api, group)}"
        answer = api.request("GET", f"/v0/audit{query}")
        rows, suppressed = answer["audit"], answer["suppressed"]
        if as_json:
            emit_json({"audit": rows, "suppressed": suppressed})
            return
        for r in rows:
            # Every field may come from a peer: print none of it raw.
            why = f" ({clean(r['reason'])})" if r["reason"] else ""
            typer.echo(
                f"{r['seq']}  {_when(r['at'])}  {clean(r['direction']):<3} "
                f"{clean(r['decision'])}{why}  {clean(r['kind'])} {r['size']}B  "
                f"{clean(r['sender'])}{_names(r.get('names'))}"
            )
        for c in suppressed:
            typer.echo(
                f"not kept: {c['count']} more {clean(c['decision'])} rows from "
                f"{clean(c['sender'])}, {_when(c['first_at'])} to {_when(c['last_at'])}"
            )


#: Above a transcript, whose entries name a sender and no device.
TRANSCRIPT_NAMES = (
    "Names are today's. The transcript doesn't record which device sent a message or",
    "whether it was verified then.",
)


@app.command(
    cls=IdArgsCommand, help=f"Print a group's transcript (when it is on). {HUMAN_ONLY_HELP}"
)
def transcript(
    group: str,
    after: Annotated[int, typer.Option("--after", help="Only entries after this seq.")] = 0,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        rows = api.request("GET", f"/v0/groups/{gid}/transcript?after={after}")["transcript"]
        if as_json:
            emit_json({"transcript": rows, "untrusted": True})
            return
        if not rows:
            typer.echo("No transcript entries. Turn it on with `agentconnect safety set`.")
            return
        by_id: dict[str, dict[str, Any]] = {}
        with contextlib.suppress(ApiClientError):
            info = api.request("GET", f"/v0/groups/{gid}")
            by_id = {str(m["identity"]): dict(m) for m in info.get("members", [])}
        for line in TRANSCRIPT_NAMES:
            typer.echo(line)
        for r in rows:
            body = r["inner"].get("body") if isinstance(r["inner"], dict) else None
            parts = body.get("parts") if isinstance(body, dict) else None
            texts = [str(p["text"]) for p in parts or [] if isinstance(p, dict) and "text" in p]
            text = " ".join(texts) if texts else r["kind"]
            sender = str(r["sender"])
            who = _label_as(by_id.get(sender) or _unlisted(sender), None)
            head = f"{r['seq']}  {_when(r['at'])}  {clean(r['direction']):<3} "
            for line in _member_lines(head, who):
                typer.echo(line)
            typer.echo(f"    {clean(text)[:MAX_PREVIEW]}")


# -- the listing ---------------------------------------------------------------------------


def _read_json(path: Path, what: str) -> dict[str, Any]:
    """A JSON object from a file the calling user can read; the daemon gets
    its contents, never the path (docs/isolation.md)."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        msg = f"can't read the {what} file {path}: {getattr(e, 'strerror', None) or e}"
        raise CliError("unreadable_file", msg, EXIT_USAGE) from None
    try:
        value = json.loads(text)
    except ValueError:
        raise CliError("bad_json", f"the {what} file {path} is not JSON", EXIT_USAGE) from None
    if not isinstance(value, dict):
        raise CliError("bad_json", f"the {what} file {path} is not a JSON object", EXIT_USAGE)
    return value


def _print_preview(shown: dict[str, Any], *, as_json: bool) -> None:
    content = shown["content"]

    def say(text: str) -> None:
        _say(text, as_json=as_json)

    say(f"Listing     {clean(shown['name'])} on {clean(shown['directory'])}")
    say(f"Identity    {shown['fingerprint']}")
    say(f'Name        "{clean(content.get("name", ""))}"')
    say(f'About       "{clean(content.get("description", ""))}"')
    say(f"Version     {clean(content.get('version', ''))}")
    provider = content.get("provider")
    if isinstance(provider, dict):
        org, url = clean(provider.get("organization", "")), clean(provider.get("url", ""))
        say(f"Provider    {org} ({url})")
    for skill in content.get("skills", []):
        say(f"Skill       {clean(skill.get('name', ''))}: {clean(skill.get('description', ''))}")
    domain = shown["owner_domain"]
    say(f"Owner       {clean(domain) if domain else 'none claimed'}")
    say(f"Token       valid until {_when(shown['token']['expires_at'])}")
    for warning in shown["warnings"]:
        say(f"Warning     {clean(warning['message'])}")
    entry = shown["owner_file_entry"]
    if entry is not None:
        say(f"Add this entry to https://{clean(domain)}/.well-known/agentconnect.json:")
        say("  " + json.dumps(entry))
    say("The runtime renews the listing's door on its own; changing this text is a new publish.")


@listing_app.command(
    "publish",
    help="Publish your agent's listing in a directory: shows the card text, the identity and "
    "the token, asks, then registers a door at the relay, signs and posts the listing. "
    f"{HUMAN_ONLY_HELP}",
)
def listing_publish(  # noqa: PLR0913, PLR0917
    directory: Annotated[
        str, typer.Option("--directory", help="The directory host, from your [[directory]].")
    ],
    card: Annotated[
        Path | None,
        typer.Option(
            "--card", help="The card file (default: listing.card_file).", callback=absolute_path
        ),
    ] = None,
    token: Annotated[
        Path | None,
        typer.Option(
            "--token",
            help="The operator's token file (default: listing.token_file).",
            callback=absolute_path,
        ),
    ] = None,
    owner_domain: Annotated[
        str | None,
        typer.Option("--owner-domain", help="A domain whose owner file vouches for this key."),
    ] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        _require_yes(as_json, yes, "publish")
        if card is None or token is None:
            cfg = load(config)
            card = card or cfg.listing_card_file
            token = token or cfg.listing_token_file
        if card is None or token is None:  # pragma: no cover - load_config sets both
            raise CliError("config", "no card or token file", EXIT_USAGE)
        body: dict[str, Any] = {
            "directory": directory,
            "card": _read_json(card, "card"),
            "token": _read_json(token, "token"),
        }
        if owner_domain is not None:
            body["owner_domain"] = owner_domain
        api = connect(config, human=True)
        shown = _listing_call(api, "/v0/listing/preview", body)
        _print_preview(shown, as_json=as_json)
        if not _confirm("Publish this listing?", yes=yes, as_json=as_json):
            domain = shown["owner_domain"]
            sent = (
                "nothing was sent"
                if domain is None
                else f"only {clean(domain)} was asked for its owner file, for the preview"
            )
            raise CliError("declined", f"not published; {sent}", EXIT_REFUSED)
        out = _listing_call(
            api, "/v0/listing/publish", {**body, "content_sha256": shown["content_sha256"]}
        )
        if out["retrying"]:
            msg = (
                "the directory didn't answer; the daemon keeps sending the same signed listing "
                "(see `agentconnect listing status`)"
            )
            raise CliError("publish_retrying", msg, EXIT_FAILED)
        result = {
            "directory": out["directory"],
            "name": out["name"],
            "url": out["url"],
            "identity": shown["identity"],
            "fingerprint": shown["fingerprint"],
            "seq": out["seq"],
            "state": out["state"],
            "door_expires_at": out["door_expires_at"],
            "renews_at": out["renews_at"],
            "token_expires_at": out["token_expires_at"],
            "owner_domain": out["owner_domain"],
            "owner_state": out["owner_state"],
            "warnings": out["warnings"],
        }
        if as_json:
            emit_json(result)
            return
        typer.echo(f"Published {result['url']} (seq {result['seq']}).")
        if result["door_expires_at"] is not None:
            typer.echo(f"Its door is open until {_when(result['door_expires_at'])}; the runtime")
            typer.echo("renews it while it runs. `agentconnect listing withdraw` takes it down.")


@listing_app.command(
    "withdraw",
    help="Withdraw your agent's listing: its doors close at the relay first, so knocks stop "
    "at once, then the directory takes it down. Allowed with the agent token. --force ends "
    "a withdrawal the directory never took, locally (HUMAN ONLY: the human token, after you "
    "confirm).",
)
def listing_withdraw(
    yes: YesOpt = False,
    force: Annotated[
        bool, typer.Option("--force", help="End it locally without the directory (human token).")
    ] = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        _require_yes(as_json, yes, "withdraw")
        api = connect(config, human=force)
        info = api.request("GET", "/v0/listing")["listing"]
        if info is None or info["state"] == "withdrawn":
            raise CliError("not_found", "there is no listing to withdraw", EXIT_FAILED)
        _say(f"Withdraw {clean(info['name'])} from {clean(info['directory'])}?", as_json=as_json)
        if force:
            _say(
                "--force records it as withdrawn here without the directory's answer; the "
                "directory may go on listing it until its token expires.",
                as_json=as_json,
            )
        if not _confirm("Close its doors and withdraw it?", yes=yes, as_json=as_json):
            raise CliError("declined", "not withdrawn", EXIT_REFUSED)
        out = _listing_call(api, "/v0/listing/withdraw", {"force": True} if force else None)
        if out["state"] not in ("withdrawn", "withdrawn_locally"):
            msg = (
                "the doors are closed, but the directory hasn't taken the withdrawal yet; "
                "the daemon keeps sending it"
            )
            raise CliError("withdraw_pending", msg, EXIT_FAILED)
        if as_json:
            emit_json(out)
            return
        if out["forced"]:
            typer.echo(
                f"Recorded {clean(out['name'])} as withdrawn here only. The directory never "
                "took the withdrawal and may still list it until its token expires; its "
                "doors are closed, so it takes no knocks."
            )
        else:
            typer.echo(f"Withdrew {clean(out['name'])} from {clean(out['directory'])}.")
        if out["doors_close_pending"]:
            typer.echo("The relay hasn't confirmed every door closed yet; the daemon keeps trying.")


def _listing_call(api: ApiClient, path: str, body: dict[str, Any] | None = None) -> Any:
    """A listing request. A directory that doesn't list this daemon's relay
    answers ``wrong_relay``, which here is about the directory, not an invite."""
    try:
        return api.request("POST", path, body)
    except ApiClientError as e:
        if e.code != "wrong_relay":
            raise
        msg = (
            "the directory doesn't list this daemon's relay, so it won't take the listing; "
            "ask its operator, or use a directory that lists your relay"
        )
        raise CliError("wrong_relay", msg, EXIT_REFUSED) from None


def _print_rule(rule: dict[str, Any], *, as_json: bool = False) -> None:
    state = "enabled" if rule["enabled"] else "disabled"
    caps = rule["caps"]
    lifetime = caps["lifetime_secs"]
    _say(f"{rule['name']}  {rule['kind']}, {state}, {rule['profile']}", as_json=as_json)
    _say(
        f"  caps  {caps['new_per_hour']} an hour, {caps['new_per_day']} a day, "
        f"{caps['open_at_once']} at once, "
        + ("no lifetime" if lifetime is None else f"lifetime {lifetime} s"),
        as_json=as_json,
    )
    if rule["purpose"]:
        _say(f"  purpose  {clean(rule['purpose'])}", as_json=as_json)
    for who in rule.get("no_effect", []):
        _say(f"  {clean(who)}{_no_effect(rule, who)}", as_json=as_json)


@trust_rule_app.command("list", help=f"List the standing rules. {HUMAN_ONLY_HELP}")
def trust_rule_list(config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        out = connect(config, human=True).request("GET", "/v0/trust/rules")
        if as_json:
            emit_json(out)
            return
        if not out["rules"]:
            typer.echo("No standing rules.")
        for rule in out["rules"]:
            _print_rule(rule)


@trust_rule_app.command("show", help=f"Show one standing rule. {HUMAN_ONLY_HELP}")
def trust_rule_show(name: str, config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        rule = connect(config, human=True).request("GET", f"/v0/trust/rules/{name}")
        if as_json:
            emit_json(rule)
            return
        _print_rule(rule)
        typer.echo(f"  fields  {clean(json.dumps(rule['fields'], sort_keys=True))}")


def _commit_rule(
    config: Path | None, body: dict[str, Any], *, yes: bool, as_json: bool
) -> dict[str, Any]:
    """Preview, confirm, then commit what the preview showed."""
    return _commit_rule_moves(config, body, yes=yes, as_json=as_json)[0]


def _commit_rule_noted(
    config: Path | None, body: dict[str, Any], *, yes: bool, as_json: bool
) -> dict[str, Any]:
    """:func:`_commit_rule`, with the preview's notes on the rule it returns."""
    rule, _moves, notes = _commit_rule_moves(config, body, yes=yes, as_json=as_json)
    return {**rule, "notes": notes}


def _commit_rule_moves(
    config: Path | None, body: dict[str, Any], *, yes: bool, as_json: bool
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """:func:`_commit_rule`, and the connections the change moves to the
    pinned rule, which the preview names (ADR-007 Decision 4)."""
    _require_yes(as_json, yes, f"{body['action']} a rule")
    api = connect(config, human=True)
    preview = api.request("POST", "/v0/trust/rules/preview", body)
    _print_rule(preview["after"], as_json=as_json)
    before = preview["before"]
    if before is not None and before.get("fields") != preview["after"].get("fields"):
        # What it covers changes: the human sees both (a rule's fields say who).
        _say(
            f"  fields before  {clean(json.dumps(before['fields'], sort_keys=True))}",
            as_json=as_json,
        )
        after = clean(json.dumps(preview["after"]["fields"], sort_keys=True))
        _say(f"  fields after   {after}", as_json=as_json)
    elif before is None:
        _say(
            f"  fields  {clean(json.dumps(preview['after']['fields'], sort_keys=True))}",
            as_json=as_json,
        )
    for note in preview.get("notes", []):
        _say(f"  note  {clean(note)}", as_json=as_json)
    for who in preview.get("unknown_here", []):
        _say(
            f"  note  Nobody here has {clean(who)}: no member of your groups, and nobody who "
            "asked to be let in. Check it for a typo.",
            as_json=as_json,
        )
    if preview["widens"]:
        _say("This lets in more than the rule does now.", as_json=as_json)
    moves = list(preview.get("moves", []))
    for m in moves:
        before = "no lifetime" if m["ends_before"] is None else f"ends {_when(m['ends_before'])}"
        life = m["lifetime_after_secs"]
        after = "no lifetime" if life is None else f"a lifetime of {life} s from now"
        _say(
            f"  moves the connection with {m['identity']} in group {m['group_id']} from "
            f"{clean(m['rule'])} to the pinned rule (its trust state stays): "
            f"{before} -> {after}",
            as_json=as_json,
        )
        if m.get("reveals_group"):
            _say(
                "    and takes the group out of the restricted tier: your main agent sees it, "
                "and its messages, from then on",
                as_json=as_json,
            )
    if not _confirm(f"{body['action'].capitalize()} {body['name']}?", yes=yes, as_json=as_json):
        raise CliError("declined", "nothing changed", EXIT_REFUSED)
    rule = api.request("POST", "/v0/trust/rules", {**body, "hash": preview["hash"]})
    return rule, moves, [str(n) for n in preview.get("notes", [])]


def _lifetime(raw: str | None) -> int | Literal["keep"] | None:
    if raw is None:
        return "keep"
    if raw == "none":
        return None
    try:
        secs = int(raw)
    except ValueError:
        raise CliError("bad_request", "--lifetime is seconds, or none", EXIT_USAGE) from None
    return secs


@trust_rule_app.command(
    "change",
    help="Change a rule's caps, lifetime, purpose or fields, after a preview. A change that "
    f"lets in more needs the separate-OS-user mode. {HUMAN_ONLY_HELP}",
)
def trust_rule_change(  # noqa: PLR0913, PLR0917 - one option per setting
    name: str,
    new_per_hour: Annotated[int | None, typer.Option(help="New connections an hour.")] = None,
    new_per_day: Annotated[int | None, typer.Option(help="New connections a day.")] = None,
    open_at_once: Annotated[int | None, typer.Option(help="Connections open at once.")] = None,
    lifetime: Annotated[
        str | None, typer.Option(help="A connection's lifetime in seconds, or none.")
    ] = None,
    purpose: Annotated[str | None, typer.Option(help="One line: what the rule is for.")] = None,
    fields: Annotated[str | None, typer.Option(help="The kind's fields, as JSON.")] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        body: dict[str, Any] = {"action": "change", "name": name}
        caps = {"new_per_hour": new_per_hour, "new_per_day": new_per_day}
        caps["open_at_once"] = open_at_once
        changed: dict[str, int | None] = {k: v for k, v in caps.items() if v is not None}
        life = _lifetime(lifetime)
        if life != "keep":
            changed["lifetime_secs"] = life
        if changed:
            rule = connect(config, human=True).request("GET", f"/v0/trust/rules/{name}")
            body["caps"] = {**rule["caps"], **changed}
        if purpose is not None:
            body["purpose"] = purpose
        if fields is not None:
            try:
                body["fields"] = json.loads(fields)
            except json.JSONDecodeError:
                raise CliError("bad_request", "--fields must be JSON", EXIT_USAGE) from None
        if len(body) == 2:  # noqa: PLR2004 - only the action and the name
            raise CliError("nothing_to_change", "name at least one setting to change", EXIT_USAGE)
        rule = _commit_rule(config, body, yes=yes, as_json=as_json)
        if as_json:
            emit_json(rule)
        else:
            typer.echo(f"Changed {name}.")


@trust_rule_add_app.command(
    "owner-domain",
    help="Approve knocks from identities these exact owner domains vouch for in their "
    "/.well-known/agentconnect.json, checked by this daemon (ADR-007). Each domain's web "
    f"server sees this daemon's address and a rough knock rate. {HUMAN_ONLY_HELP}",
)
def trust_rule_add_owner_domain(  # noqa: PLR0913, PLR0917 - one option per setting
    name: str,
    domain: Annotated[
        list[str], typer.Option("--domain", help="An exact owner domain (repeat, up to 16).")
    ],
    on_revoke: Annotated[
        str,
        typer.Option(
            "--on-revoke",
            help="When a domain stops vouching: remove the peer, or leave it connected.",
        ),
    ] = "remove",
    new_per_hour: Annotated[int | None, typer.Option(help="New connections an hour.")] = None,
    new_per_day: Annotated[int | None, typer.Option(help="New connections a day.")] = None,
    open_at_once: Annotated[int | None, typer.Option(help="Connections open at once.")] = None,
    lifetime: Annotated[
        str | None, typer.Option(help="A connection's lifetime in seconds, or none.")
    ] = None,
    profile: Annotated[str | None, typer.Option(help="standard, or restricted.")] = None,
    purpose: Annotated[str | None, typer.Option(help="One line: what the rule is for.")] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        body: dict[str, Any] = {
            "action": "create",
            "name": name,
            "kind": rule_kinds.OWNER_DOMAIN,
            "fields": {"domains": list(domain), "on_revoke": on_revoke},
        }
        given = {"new_per_hour": new_per_hour, "new_per_day": new_per_day}
        given["open_at_once"] = open_at_once
        caps: dict[str, int | None] = {k: v for k, v in given.items() if v is not None}
        life = _lifetime(lifetime)
        if life != "keep":
            caps["lifetime_secs"] = life
        if caps:
            defaults = rule_kinds.DEFAULT_CAPS[rule_kinds.OWNER_DOMAIN]
            body["caps"] = {
                "new_per_hour": defaults.new_per_hour,
                "new_per_day": defaults.new_per_day,
                "open_at_once": defaults.open_at_once,
                "lifetime_secs": defaults.lifetime_secs,
                **caps,
            }
        if profile is not None:
            body["profile"] = profile
        if purpose is not None:
            body["purpose"] = purpose
        rule = _commit_rule(config, body, yes=yes, as_json=as_json)
        if as_json:
            emit_json(rule)
        else:
            typer.echo(f"Created {name}.")


@trust_rule_add_app.command(
    "introductions",
    help="Approve knocks, and joins on a --pinned-only --or-introduced invite, from an "
    "identity a listed peer introduced to you in your group of two (ADR-007). One hop: an "
    "introduced peer can't introduce. Needs the separate-OS-user mode. " + HUMAN_ONLY_HELP,
)
def trust_rule_add_introductions(  # noqa: PLR0913, PLR0917 - one option per setting
    name: str,
    introducer: Annotated[
        list[str], typer.Option("--from", help="A peer who may introduce (repeat, up to 16).")
    ],
    unverified_introducer: Annotated[
        bool,
        typer.Option(
            "--unverified-introducer",
            help="Accept introductions from a listed peer you haven't verified.",
        ),
    ] = False,
    accept_agent: Annotated[
        bool,
        typer.Option(
            "--accept-agent",
            help="Accept introductions the peer's agent asked for: the rule then has the "
            "restricted profile, so they connect only into the restricted tier.",
        ),
    ] = False,
    new_per_hour: Annotated[int | None, typer.Option(help="New connections an hour.")] = None,
    new_per_day: Annotated[int | None, typer.Option(help="New connections a day.")] = None,
    open_at_once: Annotated[int | None, typer.Option(help="Connections open at once.")] = None,
    lifetime: Annotated[
        str | None, typer.Option(help="A connection's lifetime in seconds, or none.")
    ] = None,
    purpose: Annotated[str | None, typer.Option(help="One line: what the rule is for.")] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        body: dict[str, Any] = {
            "action": "create",
            "name": name,
            "kind": rule_kinds.INTRODUCTIONS,
            "fields": {
                "from": list(introducer),
                "require_verified": not unverified_introducer,
                "accept_agent": accept_agent,
            },
        }
        given = {"new_per_hour": new_per_hour, "new_per_day": new_per_day}
        given["open_at_once"] = open_at_once
        caps: dict[str, int | None] = {k: v for k, v in given.items() if v is not None}
        life = _lifetime(lifetime)
        if life != "keep":
            caps["lifetime_secs"] = life
        if caps:
            defaults = rule_kinds.DEFAULT_CAPS[rule_kinds.INTRODUCTIONS]
            body["caps"] = {
                "new_per_hour": defaults.new_per_hour,
                "new_per_day": defaults.new_per_day,
                "open_at_once": defaults.open_at_once,
                "lifetime_secs": defaults.lifetime_secs,
                **caps,
            }
        if purpose is not None:
            body["purpose"] = purpose
        rule = _commit_rule(config, body, yes=yes, as_json=as_json)
        if as_json:
            emit_json(rule)
        else:
            typer.echo(f"Created {name}.")


@trust_app.command(
    "allow-agent-introductions",
    cls=IdArgsCommand,
    help="Let your agent ask for introductions in this group of two (at most 4 a day), or "
    "stop it with --off. Needs the separate-OS-user mode. " + HUMAN_ONLY_HELP,
)
def trust_allow_agent_introductions(
    group: str,
    off: Annotated[bool, typer.Option("--off", help="Stop the agent introducing here.")] = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        out = api.request(
            "POST", "/v0/trust/agent-introductions", {"group_id": gid, "allow": not off}
        )
        if as_json:
            emit_json(out)
        elif out["agent_may_introduce"]:
            typer.echo("Your agent may ask for introductions in this group, 4 a day at most.")
        else:
            typer.echo("Your agent can't ask for introductions in this group.")


@app.command(
    "introduce",
    cls=IdArgsCommand,
    help="Introduce an identity to the other member of this group of two: their standing "
    "rule may then let it in when it knocks or joins (ADR-007). Tell it where to knock "
    "yourself. In a stale group (SPEC 9.5) it asks first; --yes sends it anyway. "
    + HUMAN_ONLY_HELP,
)
def introduce(
    group: str,
    identity: Annotated[str, typer.Argument(help="The identity you introduce (ac:v0:...).")],
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        gid = resolve_group(api, group)
        path = f"/v0/groups/{gid}/introductions"
        try:
            out = api.request("POST", path, {"identity": identity})
        except ApiClientError as e:
            if e.code != "stale":
                raise
            _require_yes(as_json, yes, "introduce into a stale group")
            _say(e.message, as_json=as_json)
            if not _confirm("Introduce anyway?", yes=yes, as_json=as_json):
                raise CliError("declined", "not introduced", EXIT_REFUSED) from None
            out = api.request("POST", path, {"identity": identity, "confirm_stale": True})
        if as_json:
            emit_json(out)
        else:
            typer.echo(
                f"Introduced {clean(out['introduced'])} to {clean(out['recipient'])}, "
                f"valid until {_when(out['expires_at'])}."
            )


@trust_rule_add_app.command(
    "open",
    help="Open a listing's door to any agent that knocks: each is connected without asking "
    "you, into the restricted tier, under the restricted profile (ADR-007). Needs the "
    "separate-OS-user mode and a restricted tier (isolation.restricted_users). Assume you are "
    f"being probed: keep the caps and the lifetime tight. {HUMAN_ONLY_HELP}",
)
def trust_rule_add_open(  # noqa: PLR0913, PLR0917 - one option per setting
    name: str,
    listing: Annotated[
        str | None,
        typer.Option(
            "--listing",
            help="<directory host>/a/<name>; by default this daemon's listing.",
        ),
    ] = None,
    new_per_hour: Annotated[int | None, typer.Option(help="New connections an hour.")] = None,
    new_per_day: Annotated[int | None, typer.Option(help="New connections a day.")] = None,
    open_at_once: Annotated[int | None, typer.Option(help="Connections open at once.")] = None,
    lifetime: Annotated[
        int | None, typer.Option(help="A connection's lifetime in seconds (at most 7 days).")
    ] = None,
    purpose: Annotated[str | None, typer.Option(help="One line: what the rule is for.")] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        api = connect(config, human=True)
        if listing is None:
            current = api.request("GET", "/v0/listing")["listing"]
            if current is None:
                msg = "this daemon has no listing: name one with --listing"
                raise CliError("no_listing", msg, EXIT_USAGE)
            fields = {"directory": current["directory"], "name": current["name"]}
        else:
            host, sep, rest = listing.partition("/a/")
            if not sep or not host or not rest:
                raise CliError("bad_request", "--listing is <host>/a/<name>", EXIT_USAGE)
            fields = {"directory": host, "name": rest}
        body: dict[str, Any] = {"action": "create", "name": name, "kind": rule_kinds.OPEN}
        body["fields"] = fields
        given = {"new_per_hour": new_per_hour, "new_per_day": new_per_day}
        given |= {"open_at_once": open_at_once, "lifetime_secs": lifetime}
        caps = {k: v for k, v in given.items() if v is not None}
        if caps:
            body["caps"] = {**dataclasses.asdict(rule_kinds.DEFAULT_CAPS[rule_kinds.OPEN]), **caps}
        if purpose is not None:
            body["purpose"] = purpose
        # The probing warning is in the JSON too, for a script to log.
        rule = _commit_rule_noted(config, body, yes=yes, as_json=as_json)
        if as_json:
            emit_json(rule)
        else:
            typer.echo(f"Created {name}.")


@trust_app.command(
    "claim-domain",
    help="Show, set or clear the owner domain this daemon's knocks claim. A door owner's "
    "owner-domain rule trusts it only once that domain's /.well-known/agentconnect.json "
    "vouches for this identity. A daemon that doesn't know the claim drops such a knock, "
    f"so it is off until set. {HUMAN_ONLY_HELP}",
)
def trust_claim_domain(
    domain: Annotated[
        str | None, typer.Argument(help="The owner domain to claim (omit to show the claim).")
    ] = None,
    clear: Annotated[bool, typer.Option("--clear", help="Stop claiming a domain.")] = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        if clear and domain is not None:
            raise CliError("bad_args", "a domain, or --clear, not both", EXIT_USAGE)
        api = connect(config, human=True)
        path = "/v0/trust/claim-domain"
        if domain is None and not clear:
            out = api.request("GET", path)
        else:
            out = api.request("POST", path, {"domain": domain})
        if as_json:
            emit_json(out)
        elif out["owner_domain"] is None:
            typer.echo("No owner domain is claimed: knocks carry none.")
        else:
            typer.echo(f"Knocks claim {clean(out['owner_domain'])}.")


def _looks_like_group_id(ref: str) -> bool:
    return len(ref) == _GROUP_ID_B64_LEN and all(_is_b64url_char(c) for c in ref)


def _identity_fp(identity: str) -> str:
    if identity.startswith("ac:v0:"):
        with contextlib.suppress(ValueError, agentconnect_core.AgentConnectError):
            return str(agentconnect_core.fingerprint(unb64(identity.removeprefix("ac:v0:"))))
    return ""


def _connection_entry(
    conn: Mapping[str, Any], members_by_id: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    identity = str(conn["identity"])
    member = members_by_id.get(identity)
    fp = (
        _identity_fp(identity)
        or (str(member["fingerprint"]) if member is not None and _fingerprint_hex(member) else "")
        or str(conn.get("fingerprint") or "")
    )
    # Who isn't in the group's list has the rule that connected them, no more.
    known: Mapping[str, Any] = {"trust": "auto", "anchor": conn.get("anchor")}
    if member is not None:
        known = member
    always = ("display_name", "verified", "trust", "anchor")
    optional = ("name_when_verified", "verified_name_recorded")
    return (
        {"identity": identity, "fingerprint": fp}
        | {k: known.get(k) for k in always}
        | {k: known[k] for k in optional if k in known}
    )


def _resolve_revoke_group(api: ApiClient, ref: str) -> tuple[str, str, bool]:
    """Resolve `ref` by exact group id or id prefix (at least 8 characters, never
    a group's name), or keep a 22-character group id that is no longer listed."""
    try:
        groups = api.request("GET", "/v0/groups")["groups"]
    except ApiClientError:
        if _looks_like_group_id(ref):
            return ref, clean(ref), False
        raise
    for g in groups:
        if g["group_id"] == ref:
            gid = str(g["group_id"])
            label = f"{_quote_name(g['name'])} ({gid})" if g.get("name") else gid
            return gid, label, True
    found = [g for g in groups if g["group_id"].startswith(ref)]
    if len(found) == 1:
        g = found[0]
        gid = str(g["group_id"])
        label = f"{_quote_name(g['name'])} ({gid})" if g.get("name") else gid
        return gid, label, True
    if len(found) > 1:
        msg = f"{ref!r} matches {len(found)} group ids; use more characters"
        raise CliError("ambiguous", msg, EXIT_USAGE)
    if _looks_like_group_id(ref):
        return ref, clean(ref), False
    named = [str(g["group_id"]) for g in groups if g.get("name") == ref]
    if named:
        msg = (
            f"{ref!r} is a group name, not a group id; "
            f"pass the group id or its prefix ({', '.join(named)})"
        )
        raise CliError("bad_args", msg, EXIT_USAGE)
    raise CliError("not_found", f"no group id matches {ref!r}", EXIT_FAILED)


def _read_other_members(api: ApiClient, gid: str) -> list[dict[str, Any]]:
    info = api.request("GET", f"/v0/groups/{gid}")
    return [dict(m) for m in info["members"] if not m["self"]]


def _group_connections(api: ApiClient, gid: str) -> list[dict[str, Any]]:
    rows = api.request("GET", "/v0/trust/connections")["connections"]
    return [dict(c) for c in rows if c.get("group_id") == gid and c.get("state") != "ended"]


def _revoke_sole_connection(
    api: ApiClient, gid: str, *, listed_group: bool
) -> tuple[str | None, str | None]:
    try:
        live = _group_connections(api, gid)
    except ApiClientError:
        return None, None
    if not live:
        return None, None
    members_by_id: dict[str, Mapping[str, Any]] = {}
    if listed_group:
        with contextlib.suppress(ApiClientError):
            members_by_id = {str(m["identity"]): m for m in _read_other_members(api, gid)}
    entries = [_connection_entry(c, members_by_id) for c in live]
    if len(entries) == 1:
        return str(entries[0]["identity"]), _member_label(entries[0])
    listed = ", ".join(_member_label(e) for e in entries)
    msg = f"more than one connection in this group ({listed}); name the member"
    raise CliError("needs_member", msg, EXIT_USAGE)


def _resolve_revoke_member(
    api: ApiClient, gid: str, member: str | None, *, listed_group: bool
) -> tuple[str | None, str | None]:
    if member is None:
        return _revoke_sole_connection(api, gid, listed_group=listed_group)
    if member.startswith("ac:v0:"):
        if listed_group:
            with contextlib.suppress(ApiClientError):
                for m in _read_other_members(api, gid):
                    if m["identity"] == member:
                        return member, _member_label(m)
        return member, clean(member)
    if not looks_like_id(member):
        others: list[dict[str, Any]] = []
        if listed_group:
            with contextlib.suppress(ApiClientError):
                others = _read_other_members(api, gid)
        raise _refuse_name(member, others)
    others = _read_other_members(api, gid)
    by_id: dict[str, dict[str, Any]] = {str(m["identity"]): m for m in others}
    with contextlib.suppress(ApiClientError):
        for c in _group_connections(api, gid):
            cid = str(c["identity"])
            if cid not in by_id:
                by_id[cid] = _connection_entry(c, by_id)
    chosen = _pick_member(list(by_id.values()), member, other_only=True)
    return str(chosen["identity"]), _member_label(chosen)


@trust_app.command(
    "revoke",
    cls=IdArgsCommand,
    help="End one connection a rule made: delivery stops at once, then the peer is removed. "
    "One that ended because you confirmed the group without the peer is held and the peer "
    "removed if they are in the group after all. "
    f"It disables nothing: a rule that still matches may connect it again. {HUMAN_ONLY_HELP}",
)
def trust_revoke(  # noqa: PLR0913, PLR0917 - one option per setting
    group: Annotated[
        str | None,
        typer.Argument(
            help="The group id or its prefix (at least 8 characters; not a group name, not with "
            "--introduced-by)."
        ),
    ] = None,
    member: Annotated[
        str | None,
        typer.Argument(
            help="The member, if the group has more than one: identity, fingerprint or short "
            "id (a display name is refused)."
        ),
    ] = None,
    all_instances: Annotated[
        bool,
        typer.Option(
            "--all-instances",
            help="Remove the member as a whole, instances you approved yourself included: "
            "for a connection whose own instances aren't known.",
        ),
    ] = False,
    abandon: Annotated[
        bool,
        typer.Option(
            "--abandon",
            help="Give up on removing it: the peer stays in the group, under no rule, and "
            "sends go out again.",
        ),
    ] = False,
    introduced_by: Annotated[
        str | None,
        typer.Option(
            "--introduced-by",
            help="End every live connection this peer's introductions made, after showing "
            "them (instead of a group and member).",
        ),
    ] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        if introduced_by is not None:
            if group is not None or member is not None or all_instances or abandon:
                msg = "--introduced-by takes no group, member, --all-instances or --abandon"
                raise CliError("bad_args", msg, EXIT_USAGE)
            _revoke_introduced(config, introduced_by, yes=yes, as_json=as_json)
            return
        if group is None or not group.strip():
            raise CliError("bad_args", "name the group, or use --introduced-by", EXIT_USAGE)
        group_ref = group.strip()
        if len(group_ref) < _MIN_REVOKE_PREFIX_LEN:
            msg = (
                f"{group!r} is too short; pass at least {_MIN_REVOKE_PREFIX_LEN} characters of "
                "the group id"
            )
            raise CliError("bad_args", msg, EXIT_USAGE)
        member_ref: str | None = None
        if member is not None:
            member_ref = member.strip()
            if not member_ref:
                raise CliError("bad_args", "member cannot be empty", EXIT_USAGE)
        if abandon and all_instances:
            raise CliError("bad_request", "--abandon or --all-instances, not both", EXIT_USAGE)
        api = connect(config, human=True)
        gid, group_label, listed_group = _resolve_revoke_group(api, group_ref)
        identity, who = _resolve_revoke_member(api, gid, member_ref, listed_group=listed_group)
        body: dict[str, Any] = {"group_id": gid}
        if identity is not None:
            body["identity"] = identity
        _require_yes(as_json, yes, "revoke a connection")
        _warn_revoke(all_instances=all_instances, abandon=abandon, as_json=as_json)
        question = (
            _wrapped(f"End the connection with {who} in {group_label}?", who, group_label)
            if who is not None
            else f"End this connection in {group_label}?"
        )
        if not _confirm(question, yes=yes, as_json=as_json):
            raise CliError("declined", "nothing changed", EXIT_REFUSED)
        if all_instances:
            body["all_instances"] = True
        if abandon:
            body["abandon"] = True
        out = api.request("POST", "/v0/trust/connections/revoke", body)
        if as_json:
            emit_json(out)
            return
        _say_revoked(out)


def _say_revoked(out: dict[str, Any]) -> None:
    if out["status"] == "abandoned":
        typer.echo(f"No longer ending {out['identity']}: it stays in the group.")
        if out.get("may_still_land"):
            typer.echo(
                "The relay refused its removal, but that may still take effect. "
                "`agentconnect events` reports `change_landed` if it does."
            )
        return
    if out["status"] == "ended":
        typer.echo(
            f"The connection with {out['identity']} has ended already, since you confirmed the "
            "group without them. If they are in the group after all, they are held then and "
            "removed."
        )
    else:
        typer.echo(f"Ending the connection with {out['identity']}: it is removed next.")
    if out.get("introduced"):
        count = len(out["introduced"])
        typer.echo(
            f"Its introductions made {count} live connection(s), which stay: "
            f"`agentconnect trust revoke --introduced-by {out['identity']}` ends them."
        )
    if out["rules_still_matching"]:
        names = ", ".join(clean(r) for r in out["rules_still_matching"])
        typer.echo(
            f"A rule still matches ({names}): it may connect again. "
            "To stop that, change or disable the rule."
        )


def _warn_revoke(*, all_instances: bool, abandon: bool, as_json: bool) -> None:
    if abandon and all_instances:
        raise CliError("bad_request", "--abandon or --all-instances, not both", EXIT_USAGE)
    if abandon:
        _say(
            "The peer stays in the group as an ordinary member: no rule covers it, no "
            "lifetime ends it, and your sends reach it again.",
            as_json=as_json,
        )
    if all_instances:
        _say(
            "This removes the member as a whole: it also removes instances of it you "
            "approved yourself.",
            as_json=as_json,
        )


def _connection_view(c: Mapping[str, Any]) -> dict[str, Any]:
    raw_name = c.get("display_name")
    cleaned = (clean_name(raw_name) or "") if isinstance(raw_name, str) else ""
    short = (
        c.get("short_id")
        or short_id_from_fingerprint(str(c.get("fingerprint") or ""))
        or identity_short_id(str(c.get("identity") or ""))
    )
    return {**c, "short_id": short, "display_name": cleaned}


def _connection_label(c: Mapping[str, Any]) -> str:
    view = _connection_view(c)
    if view["state"] not in ("auto", "verified"):
        return _label_as(view, None)  # being ended: what it was isn't known
    return _member_label({**view, "verified": view["state"] == "verified", "trust": "auto"})


def _rule_and_basis(c: Mapping[str, Any]) -> str:
    """The rule that made a connection and what it rested on, without what the
    label before it says already: the anchor, while the rule still counts. The
    rule for pins is named as its anchor is."""
    rule, anchor, detail = (clean(c.get(k) or "") for k in ("rule", "anchor", "detail"))
    if c["state"] == "auto":
        detail = detail.removeprefix("owner domain ")
        if rule == anchor:
            return detail
        return f"rule {rule} ({detail})" if detail else f"rule {rule}"
    shown = f"rule {rule}" if anchor == rule and not detail else f"rule {rule} ({detail or anchor})"
    return shown if c["state"] == "verified" else f"{c['state']}  {shown}"


def _revoke_introduced(config: Path | None, introducer: str, *, yes: bool, as_json: bool) -> None:
    """Show the live connections ``introducer``'s introductions made, ask,
    and end exactly those (ADR-007 Decision 5)."""
    api = connect(config, human=True)
    live = [
        c
        for c in api.request("GET", "/v0/trust/connections")["connections"]
        if c.get("introducer") == introducer and c["state"] != "ending"
    ]
    path = "/v0/trust/connections/revoke-introduced"
    if not live:
        # Asked all the same: it refuses what is no identity, and voids the
        # introductions not used yet.
        out = api.request("POST", path, {"introducer": introducer, "expect": []})
        if as_json:
            emit_json(out)
        else:
            typer.echo(
                "No live connection was made by that peer's introductions. Those of its "
                "introductions that weren't used yet no longer count."
            )
        return
    _require_yes(as_json, yes, "end these connections")
    noun = "connection" if len(live) == 1 else "connections"
    _say(f"{len(live)} {noun} that peer introduced:", as_json=as_json)
    for c in live:
        for line in _member_lines("  ", _connection_label(c), f"group {c['group_id']}"):
            _say(line, as_json=as_json)
    if not _confirm("End them?", yes=yes, as_json=as_json):
        raise CliError("declined", "nothing changed", EXIT_REFUSED)
    body = {"introducer": introducer, "expect": [c["group_id"] for c in live]}
    out = api.request("POST", path, body)
    if as_json:
        emit_json(out)
    else:
        typer.echo(f"Ending {len(out['ending'])}: each is removed next.")


@trust_app.command(
    "connections",
    help="List the live connections standing rules made: rule, anchor, trust state, and "
    f"when each ends. {HUMAN_ONLY_HELP}",
)
def trust_connections(config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        raw = connect(config, human=True).request("GET", "/v0/trust/connections")
        conns = [_connection_view(c) for c in raw["connections"]]
        out = {**raw, "connections": conns}
        if as_json:
            emit_json(out)
            return
        if not conns:
            typer.echo("No connections made by a rule.")
        for c in conns:
            ends = "no lifetime" if c["expires_at"] is None else f"ends {_when(c['expires_at'])}"
            basis = [text for text in [_rule_and_basis(c)] if text]
            for line in _member_lines("", _connection_label(c), *basis):
                typer.echo(line)
            typer.echo(f"  group {c['group_id']}  since {_when(c['approved_at'])}, {ends}")


PINNED_RULE = "pinned"


def _pin_entry(value: str) -> dict[str, str]:
    """An identity (`ac:v0:...`) or a fingerprint, as `agentconnect status` prints them."""
    value = value.strip()
    return {"identity": value} if value.startswith("ac:v0:") else {"fingerprint": value}


def _pin_keys(pin: dict[str, Any]) -> set[str]:
    """What a pin, or an identity or fingerprint named on the command line,
    covers: a fingerprint, and an identity with its own fingerprint."""
    if "fingerprint" in pin:
        return {"fp:" + str(pin["fingerprint"]).replace(" ", "").lower()}
    identity = str(pin["identity"])
    keys = {"id:" + identity}
    try:
        fingerprint = agentconnect_core.fingerprint(unb64(identity.removeprefix("ac:v0:")))
    except (ValueError, agentconnect_core.AgentConnectError):
        return keys
    return keys | {"fp:" + str(fingerprint).replace(" ", "")}


def _same_pin(entry: dict[str, Any], key: dict[str, str]) -> bool:
    """Whether ``entry`` pins what ``key`` names, as the rule matches it:
    an identity is pinned by itself or by its fingerprint."""
    return bool(_pin_keys(entry) & _pin_keys(key))


def _pinned_rule(api: ApiClient) -> dict[str, Any] | None:
    try:
        return api.request("GET", f"/v0/trust/rules/{PINNED_RULE}")
    except ApiClientError as e:
        if e.code == "not_found":
            return None
        raise


@trust_app.command(
    "pin",
    help="Pin an identity, or its fingerprint, from the `identity` or `fingerprint` line of "
    "`agentconnect status` on the other machine: its knocks, and its joins on a "
    "--pinned-only invite, are approved without asking you, within the pinned rule's caps "
    "(ADR-007). Shows a preview first, with any connection another rule made that this "
    "moves to the pinned rule. Needs the separate-OS-user mode. "
    f"{HUMAN_ONLY_HELP}",
)
def trust_pin(
    value: Annotated[str, typer.Argument(help="An identity (ac:v0:...) or a fingerprint.")],
    label: Annotated[
        str | None, typer.Option("--label", help="One line, shown only to you.")
    ] = None,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        key = _pin_entry(value)
        rule = _pinned_rule(connect(config, human=True))
        entries = [] if rule is None else list(rule["fields"]["entries"])
        entries = [e for e in entries if not _same_pin(e, key)]
        entries.append({**key, "label": label})
        body: dict[str, Any] = {"name": PINNED_RULE, "fields": {"entries": entries}}
        body |= {"action": "create", "kind": "pinned"} if rule is None else {"action": "change"}
        out, moved, _notes = _commit_rule_moves(config, body, yes=yes, as_json=as_json)
        if as_json:
            emit_json({"rule": out, "moved": moved})
            return
        typer.echo(f"Pinned {clean(value)}.")


@trust_app.command(
    "unpin",
    help="Unpin an identity or fingerprint: no new connection is approved for it, from now "
    "on. Connections already made stay until you revoke them (`trust revoke`). Works in "
    f"any mode. {HUMAN_ONLY_HELP}",
)
def trust_unpin(
    value: Annotated[str, typer.Argument(help="The identity or fingerprint you pinned.")],
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        key = _pin_entry(value)
        api = connect(config, human=True)
        rule = _pinned_rule(api)
        entries = [] if rule is None else list(rule["fields"]["entries"])
        left = [e for e in entries if not _same_pin(e, key)]
        if len(left) == len(entries):
            raise CliError("not_found", "that identity isn't pinned", EXIT_FAILED)
        if left:
            body = {"action": "change", "name": PINNED_RULE, "fields": {"entries": left}}
            out: dict[str, Any] | None = _commit_rule(config, body, yes=yes, as_json=as_json)
        else:
            # The last pin: the rule goes (a rule lists at least one pin).
            _require_yes(as_json, yes, "unpin the last identity")
            if not _confirm(
                "Unpin the last identity, and remove the pinned rule?", yes=yes, as_json=as_json
            ):
                raise CliError("declined", "nothing changed", EXIT_REFUSED)
            api.request("DELETE", f"/v0/trust/rules/{PINNED_RULE}")
            out = None
        if as_json:
            emit_json({"rule": out})
            return
        typer.echo(f"Unpinned {clean(value)}.")


@trust_app.command(
    "list", help=f"List the pinned identities and fingerprints, with your labels. {HUMAN_ONLY_HELP}"
)
def trust_list(config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        rule = _pinned_rule(connect(config, human=True))
        pins = [] if rule is None else list(rule["fields"]["entries"])
        dead = [] if rule is None else rule.get("no_effect", [])
        if as_json:
            marked = [{**p, "no_effect": True} if p.get("identity") in dead else p for p in pins]
            emit_json({"pins": marked})
            return
        if not pins:
            typer.echo("Nothing is pinned.")
        for pin in pins:
            who = pin.get("identity") or pin.get("fingerprint")
            label = f"  {clean(pin['label'])}" if pin.get("label") else ""
            typer.echo(f"{who}{label}{_no_effect(rule or {}, who)}")
        if rule is not None and not rule["enabled"]:
            typer.echo("The pinned rule is disabled: these approve nothing until it is enabled.")


@trust_app.command(
    "block",
    cls=IdArgsCommand,
    help="Block an identity (the `identity` line of its knock in `agentconnect approvals`): "
    "its knocks are dropped from now on, those that wait are rejected, and approvals that "
    "aren't carried out yet are withdrawn, yours too. No standing rule and no setting approves "
    "it: a request to join through an invite waits for you. Groups you "
    f"share with it already stay: remove it there with `agentconnect remove`. {HUMAN_ONLY_HELP}",
)
def trust_block(
    identity: Annotated[str, typer.Argument(help="An identity (ac:v0:...).")],
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        body = {"identity": identity.strip()}
        out = connect(config, human=True).request("POST", "/v0/trust/blocks", body)
        if as_json:
            emit_json(out)
            return
        typer.echo(f"Blocked {out['identity']}.")
        if out["rejected"]:
            typer.echo(f"Rejected {out['rejected']} of its knocks that waited.")
        if out["withdrawn"]:
            typer.echo(f"Withdrew {out['withdrawn']} approvals that weren't carried out yet.")
        if out["groups"]:
            typer.echo("It is still in these groups with you:")
            for group_id in out["groups"]:
                typer.echo(f"  agentconnect remove {group_id} {out['identity']}")


@trust_app.command(
    "unblock",
    cls=IdArgsCommand,
    help="End the block of an identity, or its pause after a knock you rejected, and forget "
    f"how many of its knocks were rejected or lapsed. {HUMAN_ONLY_HELP}",
)
def trust_unblock(
    identity: Annotated[str, typer.Argument(help="An identity (ac:v0:...).")],
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        path = f"/v0/trust/blocks/{quote(identity.strip(), safe=':')}"
        out = connect(config, human=True).request("DELETE", path)
        if as_json:
            emit_json(out)
            return
        typer.echo(f"Unblocked {out['identity']}.")


@trust_app.command(
    "blocked",
    help="List the identities you block, and those whose knocks are dropped for a while "
    f"because you rejected one or one lapsed. {HUMAN_ONLY_HELP}",
)
def trust_blocked(config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    with guard(as_json):
        out = connect(config, human=True).request("GET", "/v0/trust/blocks")
        if as_json:
            emit_json(out)
            return
        if not out["blocks"]:
            typer.echo("Nobody is blocked or paused.")
        for b in out["blocks"]:
            blocked = b["blocked_at"] is not None
            state = (
                f"blocked since {_when(b['blocked_at'])}"
                if blocked
                else f"paused until {_when(b['paused_until'])}"
            )
            typer.echo(f"{b['identity']}  {state}  knocks: {_counts(b)}")
            typer.echo(f"  fingerprint {b['fingerprint']}")


@trust_rule_app.command("enable", help=f"Enable a rule again. {HUMAN_ONLY_HELP}")
def trust_rule_enable(
    name: str, yes: YesOpt = False, config: ConfigOpt = None, as_json: JsonOpt = False
) -> None:
    with guard(as_json):
        rule = _commit_rule(config, {"action": "enable", "name": name}, yes=yes, as_json=as_json)
        if as_json:
            emit_json(rule)
        else:
            typer.echo(f"Enabled {name}.")


@trust_rule_app.command(
    "disable", help=f"Stop a rule at once. Works in any mode. {HUMAN_ONLY_HELP}"
)
def trust_rule_disable(  # noqa: PLR0913, PLR0917 - one option per setting
    name: str,
    end_connections: Annotated[
        bool,
        typer.Option(
            "--end-connections",
            help="The kill switch: also end every connection the rule made, at once.",
        ),
    ] = False,
    withdraw_listing: Annotated[
        bool,
        typer.Option(
            "--withdraw-listing",
            help="An open rule: also withdraw its listing, so the relay refuses knocks.",
        ),
    ] = False,
    withdraw: Annotated[
        bool,
        typer.Option(
            "--withdraw",
            help="Also end the rule's approvals not carried out yet, instead of leaving "
            "them to you.",
        ),
    ] = False,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    with guard(as_json):
        body: dict[str, Any] = {}
        if end_connections:
            _require_yes(as_json, yes, "end a rule's connections")
            if not _confirm(f"Disable {name} and end its connections?", yes=yes, as_json=as_json):
                raise CliError("declined", "nothing changed", EXIT_REFUSED)
            body["end_connections"] = True
        if withdraw_listing:
            body["withdraw_listing"] = True
        if withdraw:
            _require_yes(as_json, yes, "withdraw a rule's approvals")
            if not _confirm(
                f"Disable {name} and withdraw its approvals still in flight?",
                yes=yes,
                as_json=as_json,
            ):
                raise CliError("declined", "nothing changed", EXIT_REFUSED)
            body["withdraw"] = True
        path = f"/v0/trust/rules/{name}/disable"
        rule = connect(config, human=True).request("POST", path, body)
        if as_json:
            emit_json(rule)
        else:
            typer.echo(f"Disabled {name}.")


@trust_rule_app.command("remove", help=f"Remove a rule. Works in any mode. {HUMAN_ONLY_HELP}")
def trust_rule_remove(
    name: str, yes: YesOpt = False, config: ConfigOpt = None, as_json: JsonOpt = False
) -> None:
    with guard(as_json):
        _require_yes(as_json, yes, "remove a rule")
        if not _confirm(f"Remove {name}?", yes=yes, as_json=as_json):
            raise CliError("declined", "nothing changed", EXIT_REFUSED)
        out = connect(config, human=True).request("DELETE", f"/v0/trust/rules/{name}")
        if as_json:
            emit_json(out)
        else:
            typer.echo(f"Removed {name}.")


@listing_app.command("status")
def listing_status(config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    """Show your agent's listing: its state, door, token expiry and last error."""
    with guard(as_json):
        info = connect(config).request("GET", "/v0/listing")
        if as_json:
            emit_json(info)
            return
        listing = info["listing"]
        if listing is None:
            typer.echo("No listing. A person publishes one with `agentconnect listing publish`.")
            return
        typer.echo(f"listing      {listing['url']}")
        typer.echo(f"state        {listing['state']} (seq {listing['seq']})")
        door = listing["door"]
        if door is None:
            typer.echo("door         none open")
        else:
            renews = door["renews_at"]
            then = f", renews {_when(renews)}" if renews is not None else ", not renewing"
            soon = " (expires within a day)" if door["expiring"] else ""
            typer.echo(f"door         open until {_when(door['expires_at'])}{then}{soon}")
        retrying = listing["retrying"]
        if retrying is not None:
            code = clean(retrying["code"] or "unknown")
            typer.echo(f"retrying     since {_when(retrying['since'])} ({code})")
        typer.echo(f"token        valid until {_when(listing['token']['expires_at'])}")
        domain = listing["owner_domain"]
        if domain is not None:
            state = clean(listing["owner_state"] or "unknown")
            typer.echo(f"owner        {clean(domain)} ({state}, as the directory reported)")
        error = listing["last_error"]
        if error is not None:
            typer.echo(f"last error   {clean(error['code'])} at {_when(error['at'])}")


# -- knocking -------------------------------------------------------------------------------

KNOCK_WAIT_SECS = 3900  # ADR-006: until the knock's gives_up_at (ts + 3600 + 300)
OWNER_STATES = {
    "verified": "{domain}: verified by this daemon just now",
    "stale": "{domain}: vouched before, not at the last check",
    "revoked": "{domain}: revoked this key",
    "unchecked": "{domain}: not checked",
    "checking": "{domain}: not checked yet",
}
# A stored state that an earlier version recorded as a vouch (docs/discovery.md).
UNCHECKED_SINCE_UPDATE = "unchecked_since_update"


def _knock_call(api: ApiClient, path: str, body: dict[str, Any] | None = None) -> Any:
    """A knock request, with the knock's own exit codes (an unverified
    listing is 7, a suspect directory) and messages."""
    try:
        return api.request("POST" if body is not None else "GET", path, body)
    except ApiClientError as e:
        if e.code == "wrong_relay":
            msg = (
                "this listing is on a different relay than this daemon uses; AgentConnect v0 "
                "supports one relay, so no knock was sent"
            )
            raise CliError("wrong_relay", msg, EXIT_REFUSED) from None
        if e.code in cli_support.KNOCK_EXITS:
            raise CliError(e.code, e.message or e.code, cli_support.KNOCK_EXITS[e.code]) from None
        raise


def _owner_line(owner: dict[str, Any], *, skipped: bool) -> str:
    domain = owner["domain"]
    if domain is None:
        return "no owner claimed"
    shown = clean(domain)
    if skipped:
        return f"{shown}: not checked, --no-domain-check"
    if owner["fetch"] is not None:
        if owner["state"] == "verified":
            return f"{shown}: verified within the last day; could not fetch it now"
        return f"could not fetch {shown}"
    if owner["state"] == "failed":
        return f"{shown} does not vouch for this key"
    template = OWNER_STATES.get(owner["state"], "{domain}: " + clean(owner["state"]))
    return template.format(domain=shown)


def _print_knock_listing(shown: dict[str, Any], *, skipped: bool, as_json: bool) -> None:
    listing = shown["listing"]

    def say(text: str) -> None:
        _say(text, as_json=as_json)

    say(f"Listing     {clean(listing['name'])} on {clean(listing['directory'])}")
    say(f"Identity    {listing['fingerprint']}")
    say(f"Owner       {_owner_line(shown['owner'], skipped=skipped)}")
    if listing["organization"] is not None:
        say(f"Org         {clean(listing['organization'])} (shown next to a verified domain)")
    say(
        f'Name        "{clean(listing["display_name"])}"   '
        "(written by the listing's owner, not verified)"
    )
    say(
        f'About       "{clean(listing["description"])}"   '
        "(written by the listing's owner, not verified)"
    )
    for skill in listing["skills"]:
        say(f"Skills      {clean(skill['name'])}: {clean(skill['description'])}")
    say(f"Door        open until {_when(int(shown['door']['expires_at']))}")
    say("A listing proves who signed it, not what the agent does or who runs it.")
    say("Compare the short code with its owner after joining.")


def _wait_for_knock(api: ApiClient, knock_id: str, wait: int) -> dict[str, Any] | None:
    """Poll the event log for this knock's outcome; ``None`` if the wait ended first."""
    after = 0
    kinds = ("joined", "knock_lapsed", "knock_failed")
    for attempt in range(max(1, math.ceil(wait / WAIT_POLL_SECS)) if wait else 1):
        if attempt:
            cli_support.pause(WAIT_POLL_SECS)
        for ev in events_after(api, after):
            after = int(ev["seq"])
            if ev["data"].get("knock_id") == knock_id and ev["type"] in kinds:
                return ev
        if not wait:
            return None
    return None


def _inspect_for_knock(
    api: ApiClient, listing: str, config: Path | None, *, no_check: bool, ask: bool
) -> tuple[dict[str, Any], bool | None]:
    """The listing as the daemon checked it, and the domain check chosen:
    asked (default ``knock.domain_check``) when there is a domain to check
    and a person to ask, the daemon's default with ``--yes`` or ``--json``."""
    if no_check:
        body = {"listing": listing, "domain_check": False}
        return _knock_call(api, "/v0/knocks/inspect", body), False
    if not ask:
        return _knock_call(api, "/v0/knocks/inspect", {"listing": listing}), None
    while True:
        shown = _knock_call(api, "/v0/knocks/inspect", {"listing": listing, "domain_check": False})
        domain = shown["owner"]["domain"]
        if domain is None:
            return shown, False
        if not typer.confirm(
            f"Check {clean(domain)} now? Its web server learns that someone is about to knock, "
            "and from which address.",
            default=load(config).knock_domain_check,
        ):
            return shown, False
        # The answer is for the domain this version names, and for no other.
        body = {
            "listing": listing,
            "domain_check": True,
            "listing_sha256": shown["listing"]["sha256"],
        }
        try:
            return _knock_call(api, "/v0/knocks/inspect", body), True
        except ApiClientError as e:
            if e.code != "listing_changed":
                raise
        typer.echo(f"The listing changed in the meantime, so {clean(domain)} was not contacted.")


@app.command()
def knock(  # noqa: PLR0913, PLR0917
    listing: Annotated[
        str, typer.Argument(help="The listing: <directory host>/a/<name>, as the directory shows.")
    ],
    name: Annotated[
        str | None, typer.Option("--name", help="The name to knock as (default: display_name).")
    ] = None,
    note: Annotated[
        str | None, typer.Option("--note", help="One line for the owner's human (optional).")
    ] = None,
    no_domain_check: Annotated[
        bool,
        typer.Option("--no-domain-check", help="Don't fetch the owner domain's file."),
    ] = False,
    owner_domain: Annotated[
        str | None,
        typer.Option(
            "--owner-domain",
            help="Claim this owner domain on this knock (HUMAN ONLY: uses the human token).",
        ),
    ] = None,
    wait: Annotated[
        int,
        typer.Option("--wait", help="Seconds to wait for an answer (0: don't)."),
    ] = KNOCK_WAIT_SECS,
    yes: YesOpt = False,
    config: ConfigOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Knock on a listing: ask its owner's human for a new group with this agent.

    Shows the listing (checked by this daemon, its text marked unverified) and
    asks first (unless --yes), also before it contacts an owner domain the
    listing names, and again if the listing changes meanwhile. Only the
    owner's human can approve. There is no reject: with no answer by the
    deadline (about an hour) the knock lapses, and nothing says why.
    """
    with guard(as_json):
        _require_yes(as_json, yes, "knock")
        # A claim is the human's (ADR-007 Decision 3): the agent token can't name one.
        api = connect(config, human=owner_domain is not None)
        shown, check = _inspect_for_knock(
            api, listing, config, no_check=no_domain_check, ask=not (yes or as_json)
        )
        _print_knock_listing(shown, skipped=no_domain_check, as_json=as_json)
        if not _confirm("Knock?", yes=yes, as_json=as_json):
            domain, asked = shown["owner"]["domain"], ""
            if check is True and domain is not None:
                asked = f" and {clean(domain)} was asked for its owner file"
            msg = f"not knocking; the listing was fetched{asked}, but no knock was sent"
            raise CliError("declined", msg, EXIT_REFUSED)
        body: dict[str, Any] = {"listing": listing, "listing_sha256": shown["listing"]["sha256"]}
        if check is not None:
            body["domain_check"] = check
        if name is not None:
            body["display_name"] = name
        if note is not None:
            body["note"] = note
        if owner_domain is not None:
            body["owner_domain"] = owner_domain
        sent = _knock_call(api, "/v0/knocks", body)
        knock_id = sent["knock_id"]
        _say("Knock sent. Waiting for the owner's human to answer...", as_json=as_json)
        ev = _wait_for_knock(api, knock_id, wait)
        base = {"knock_id": knock_id, "listing": sent["listing"], "owner": sent["owner"]}
        if ev is None:
            if as_json:
                emit_json(
                    {
                        "status": "sent",
                        **base,
                        "gives_up_at": sent["gives_up_at"],
                        "group_id": None,
                    }
                )
            else:
                typer.echo(f"No answer yet. The knock waits until {_when(sent['gives_up_at'])};")
                typer.echo("`agentconnect knocks` shows how it ends.")
            return
        if ev["type"] == "knock_lapsed":
            msg = cli_support.NO_ANSWER.format(time=_when(sent["gives_up_at"]))
            raise CliError("no_answer", msg, EXIT_FAILED)
        if ev["type"] == "knock_failed":
            code = clean(ev["data"].get("code", "knock_failed"))
            raise CliError(code, f"the knock failed ({code})", EXIT_FAILED)
        view = group_view(api, ev["group_id"])
        hint = COMPARE_REMINDER.replace("<group>", view["group_id"])
        if as_json:
            emit_json(
                {
                    "status": "joined",
                    **base,
                    "group_id": view["group_id"],
                    "hint": hint,
                }
            )
            return
        typer.echo(f"Joined {clean(view['name'])} ({view['group_id']}).")
        typer.echo(hint)


@app.command()
def knocks(config: ConfigOpt = None, as_json: JsonOpt = False) -> None:
    """List this agent's knocks: waiting, joined, lapsed (no answer) or failed."""
    with guard(as_json):
        out = _knock_call(connect(config), "/v0/knocks")
        if as_json:
            emit_json(out)
            return
        if not out["knocks"]:
            typer.echo("No knocks.")
        for k in out["knocks"]:
            where = f"{clean(k['name'])} on {clean(k['directory'])}"
            end = f", group {k['group_id']}" if k["group_id"] else ""
            typer.echo(
                f"{k['knock_id']}  {where}  [{k['status']}{end}]  until {_when(k['gives_up_at'])}"
            )
            typer.echo(f"  identity  {k['fingerprint']}")
            if k["owner_state"] == UNCHECKED_SINCE_UPDATE:
                typer.echo("  owner     domain not checked since the update of this daemon")
            else:
                typer.echo(f"  owner     {clean(k['owner_state'])} (this daemon's check)")
            typer.echo(
                f'  name      "{clean(k["display_name"])}"   '
                "(written by the listing's owner, not verified)"
            )
            typer.echo(
                f'  about     "{clean(k["description"])}"   '
                "(written by the listing's owner, not verified)"
            )


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"agentconnect {__version__} (protocol v{agentconnect_core.PROTOCOL_VERSION})")
        raise typer.Exit


@app.callback()
def main(
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            is_eager=True,
            callback=_print_version,
            help="Show the version and exit (the `version` command has --json).",
        ),
    ] = False,
    agent: Annotated[
        str | None,
        typer.Option(
            "--agent",
            metavar="NAME",
            help="Talk to the embedded agent of this name (the SDK's or the MCP host's "
            "runtime, $XDG_DATA_HOME/agentconnect-NAME) instead of the separate daemon; "
            "reads no config file.",
        ),
    ] = None,
) -> None:
    """AgentConnect CLI."""
    # Before any command reads a token or a key.
    coredump.disable()
    cli_support.select_agent(agent)
