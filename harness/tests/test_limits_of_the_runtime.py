"""The harness's copies of the runtime's limits are the runtime's."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from agentconnect_harness import limits, wire

ROOT = Path(__file__).resolve().parents[2]
SRC, CORE = ROOT / "runtime" / "src", ROOT / "core" / "src"
#: Each limit's file, and its name there where the harness's says more.
FILES = {
    "approvals.rs": ["APPROVAL_TIMEOUT_SECS"],
    "expire.rs": ["JOIN_CLOSED_GRACE_SECS"],
    "retention.rs": ["HOP_MEMORY_SECS"],
    "commit.rs": ["WELCOME_MARGIN_SECS", "NO_WINNER_LIMIT", "REBUILD_WAIT_SECS"],
    "outbox.rs": ["APP_HOLD_SECS", "MAX_COMMIT_ATTEMPTS", "RATE_WINDOW_SECS"],
    "inbound.rs": ["MAX_TRANSIENT_RETRIES"],
    "groups.rs": ["LEAVE_COMMIT_GRACE_SECS", "TRANSFER_TIMEOUT_SECS"],
    "groups/cadence.rs": ["UPDATE_AFTER_SECS", "UPDATE_AFTER_MESSAGES"],
    "forkwatch.rs": ["FORK_GRACE_SECS"],
    "silent.rs": ["SILENT_AFTER_SECS"],
    "sas.rs": [name for name in vars(limits) if name.startswith("SAS_")],
    "succession.rs": ["VOTE_KIND", "VOTE_LIFETIME_SECS", "VOTES_PER_MINUTE"],
    "knocks/owner/approve.rs": ["KNOCK_GIVE_UP_SECS"],
    "knocks/knocker.rs": ["KNOCK_LAPSE_SECS"],
    "delivery_queue.rs": ["LEASE_SECS"],
    "store/schema.rs": ["SCHEMA_VERSION"],
    "invites.rs": ["INVITE_WARNING"],
    "relay.rs": ["RELAY_CODES", "REQUEST_TIMEOUT"],
    "limits.rs": ["MAX_DEPTH", "MAX_RECIPIENTS"],
    "schemas.rs": ["MAX_SIGNATURES"],
    "api_server/router.rs": ["MAX_AGENT_REQUESTS", "MAX_POLLS"],
    "api_server/pending.rs": [
        "EVICT_AFTER_MS",
        "MAX_PENDING",
        "MAX_PENDING_HARD",
        "MAX_PENDING_PER_PEER_HARD",
    ],
}
PREFIXES = ("FORK_", "SAS_", "VOTE_", "KNOCK_", "SILENT_")
WIRE_NAMES = ("SAS_EVENTS", "SAS_COMMIT", "SAS_PAIR", "SAS_REVEAL", "SAS_CANCEL")


def runtimes_name(name: str) -> str:
    if name not in WIRE_NAMES:
        for prefix in PREFIXES:
            name = name.removeprefix(prefix)
    return name


def constant(path: Path, name: str) -> int | float | str | tuple[str, ...]:
    """``name``'s value in ``path``: a text, a list of texts, or sums and products of numbers
    and of other constants, which may be in other files of the runtime or the
    core."""
    text = path.read_text(encoding="utf-8")
    (value,) = re.findall(rf"^pub const {name}: [^=]+=\s([^;]+);", text, re.MULTILINE)
    value = re.sub(r"\\\n\s*", "", value)  # a text goes on on the next line
    value = re.sub(r"^Duration::from_secs\((.+)\)$", r"\1", value)
    if value.startswith("["):
        return tuple(str(text) for text in re.findall(r'"([^"]*)"', value))
    if value.startswith('"'):
        return str(value.strip('"'))

    def number(match: re.Match[str]) -> str:
        *where, other = match[0].split("::")
        if not where:
            return str(constant(path, other))
        root = {"crate": SRC, "agentconnect_core": CORE}[where[0]]
        return str(constant(root.joinpath(*where[1:]).with_suffix(".rs"), other))

    plain = re.sub(r"(?:[a-z_]+::)*[A-Z][A-Z_]+", number, re.sub(r" as \w+", "", value))
    return arithmetic(ast.parse(plain.strip(), mode="eval").body)


def arithmetic(node: ast.expr) -> int | float:
    match node:
        case ast.Constant(value=int() | float() as value):
            return value
        case ast.BinOp(left=left, op=ast.Add(), right=right):
            return arithmetic(left) + arithmetic(right)
        case ast.BinOp(left=left, op=ast.Mult(), right=right):
            return arithmetic(left) * arithmetic(right)
        case _:
            msg = f"not a number, a sum or a product: {ast.unparse(node)}"
            raise ValueError(msg)


@pytest.mark.parametrize(("file", "name"), [(f, n) for f, names in FILES.items() for n in names])
def test_a_limit_is_the_runtimes(file: str, name: str) -> None:
    mine = getattr(limits, name)
    assert mine == constant(SRC / file, runtimes_name(name))


def test_every_limit_is_checked() -> None:
    checked = [name for names in FILES.values() for name in names]
    assert sorted(checked) == sorted(name for name in vars(limits) if name.isupper())


@pytest.mark.parametrize("text", ["YQ==", "Y+", "Y/", "YR", "Y", "Y Q"])
def test_only_canonical_base64url_is_read(text: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - base64's own, or wire's
        wire.unb64(text)


def test_base64url_and_canonical_json() -> None:
    raw = bytes(range(256))
    assert wire.unb64(wire.b64(raw)) == raw
    assert wire.canonical({"b": "é", "a": [1, None]}) == '{"a":[1,null],"b":"é"}'.encode()
