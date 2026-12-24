"""Standing rules are a person's (ADR-007 Decision 1): only the human token reads
or changes one, nothing else can widen one, and outside the separate-OS-user mode
nothing can create or widen one at all, because the agent can read the human
token there, and a rule would turn one injection into a standing connection.

The machinery is tested with a fake kind; the `pinned` kind's own fields
are tested at the end. Nothing here approves anything: evaluation is tested
in the runtime (``runtime/tests/trust_evaluation_vectors.rs``).
"""

from __future__ import annotations

import ast
import asyncio
import base64
import dataclasses
import inspect
import json
import os
import random
import re
import shutil
import stat
import tempfile
import textwrap
import types
import typing
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac
import agentconnect_sdk
from agentconnect import config as config_mod
from agentconnect._node import open_node
from agentconnect.clock import FakeClock
from agentconnect.config import Config, ConfigError, ConfigSource, load_config, load_source
from agentconnect.identity import Seeded
from agentconnect.isolation import PeerGate
from agentconnect.mcp.tools import TOOLS
from agentconnect.runtime import AgentApi, Options
from agentconnect.tokens import HUMAN_TOKEN_FILE
from agentconnect_sdk import embedded

NOW = 1_800_000_000
RULES = "/v0/trust/rules"


# Whole parts of a name: ``untrusted`` is about something else.
RULE_WORDS = re.compile(r"(^|_)(rules?|trust|pin|unpin|widen)(_|$)")
#: Read-only data on a delivery, named one by one with its module: what this
#: daemon's human decided about the sender (ADR-007 Decision 2), never a way
#: to a rule.
RULE_WORD_DATA = frozenset(
    {
        "agentconnect_sdk.models.Sender.trust",
        "agentconnect_sdk.models.Sender.anchor",
        "agentconnect_sdk.models.TrustState.auto_members",
        "agentconnect_sdk.models.Message.trust_state",
    }
)


def _self_attributes(cls: type) -> set[str]:
    """Names assigned as ``self.<name> = ...`` in the class's own source and
    its bases': attributes that exist only on instances."""
    out: set[str] = set()
    for klass in cls.__mro__:
        try:
            tree = ast.parse(textwrap.dedent(inspect.getsource(klass)))
        except (OSError, TypeError):
            continue
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.ctx, ast.Store)
                and isinstance(node.value, ast.Name)
                and node.value.id == "self"
            ):
                out.add(node.attr)
    return out


def _annotated(cls: type) -> set[str]:
    try:
        return set(typing.get_type_hints(cls))
    except Exception:  # a forward reference it can't resolve
        return {n for k in cls.__mro__ for n in getattr(k, "__annotations__", {})}


def _member_names(obj: object) -> set[str]:
    """Every name ``obj`` has or its instances get: class members, an
    instance's own attributes, dataclass fields (with or without a default),
    annotated attributes, and attributes set on ``self`` in its methods."""
    names = {n for n, _ in inspect.getmembers(obj)}
    if inspect.ismodule(obj):
        return names
    cls = obj if isinstance(obj, type) else type(obj)
    if not isinstance(obj, type):
        names |= set(getattr(obj, "__dict__", {}))
    if dataclasses.is_dataclass(cls):
        names |= {f.name for f in dataclasses.fields(cls)}
    return names | _annotated(cls) | _self_attributes(cls)


def _owner(obj: object) -> str:
    if inspect.ismodule(obj):
        return obj.__name__
    cls = obj if isinstance(obj, type) else type(obj)
    return f"{cls.__module__}.{cls.__qualname__}"


def _ways_to_a_rule(obj: object) -> list[str]:
    """Every public member of ``obj`` whose name reads like a rule operation,
    whatever it holds (a method, a property, a descriptor or data), but the
    allowlisted data fields, keyed by module and qualified name."""
    owner = _owner(obj)
    names = sorted(f"{owner}.{n}" for n in _member_names(obj) if not n.startswith("_"))
    return [n for n in names if RULE_WORDS.search(n.rsplit(".", 1)[1]) and n not in RULE_WORD_DATA]


def test_the_agent_api_the_sdk_and_the_tools_have_no_way_to_a_rule() -> None:
    names = [n for n, _ in inspect.getmembers(AgentApi) if not n.startswith("__")]
    assert not [n for n in names if RULE_WORDS.search(n)]
    assert not _ways_to_a_rule(AgentApi)
    assert not [t.name for t in TOOLS if RULE_WORDS.search(t.name)]
    public = [getattr(agentconnect_sdk, n) for n in agentconnect_sdk.__all__]
    sdk = (agentconnect_sdk.AgentConnect, agentconnect_sdk.Group, embedded, embedded.EmbeddedHost)
    for obj in (*public, *sdk):
        assert not _ways_to_a_rule(obj), obj


def test_only_the_named_data_fields_are_let_through() -> None:
    """A member not on the allowlist fails, whatever it holds."""

    class Sender:
        trust = "auto"

        @property
        def trust_rule(self) -> str:
            return "a rule"

        pin = staticmethod(lambda: None)

    owner = f"{Sender.__module__}.{Sender.__qualname__}"
    assert _ways_to_a_rule(Sender) == [f"{owner}.pin", f"{owner}.trust", f"{owner}.trust_rule"]
    # The real Sender's ``trust`` is let through by its module and name only.
    assert _ways_to_a_rule(agentconnect_sdk.Sender) == []


def test_attributes_only_instances_have_are_checked() -> None:
    """Set in ``__init__``, or a dataclass field with no default: neither is
    a class attribute ``inspect.getmembers`` sees on the class."""

    class Client:
        def __init__(self) -> None:
            self.trust_rules = object()  # a client for the rule routes, say

    @dataclasses.dataclass
    class Payload:
        pin: str

    assert _ways_to_a_rule(Client) == [f"{_owner(Client)}.trust_rules"]
    assert _ways_to_a_rule(Client()) == [f"{_owner(Client)}.trust_rules"]
    assert _ways_to_a_rule(Payload) == [f"{_owner(Payload)}.pin"]
    # Message.trust_state is such a field: let through by name, not missed.
    assert "trust_state" in _member_names(agentconnect_sdk.Message)
    assert _ways_to_a_rule(agentconnect_sdk.Message) == []


def test_the_allowlist_names_the_module_too() -> None:
    """Another module's class named ``Sender`` doesn't get ``trust`` through."""
    other = types.new_class("Sender", exec_body=lambda ns: ns.update({"trust": object()}))
    other.__module__ = "agentconnect_sdk.somewhere_else"
    assert _ways_to_a_rule(other) == ["agentconnect_sdk.somewhere_else.Sender.trust"]


@pytest.mark.parametrize("table", ["trust", "rules"])
def test_the_config_has_no_table_for_rules(tmp_path: Path, table: str) -> None:
    path = tmp_path / "config.toml"
    path.write_text(f'[{table}]\nname = "x"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="human token"):
        load_config(path, {"HOME": str(tmp_path)})


@pytest.fixture
def short_dir() -> Iterator[Path]:
    """A short path: the agent directory holds a Unix socket (about 100 bytes)."""
    d = Path(tempfile.mkdtemp(prefix="ac-tr-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _isolated_config(tmp_path: Path) -> Path:
    """What an agent running as the daemon's user can write for itself: the
    mode on, its own group, directories it owns, in a file it owns."""
    data, agent = tmp_path / "data", tmp_path / "agent"
    data.mkdir(mode=0o700)
    agent.mkdir(mode=0o750)
    agent.chmod(0o750)
    path = tmp_path / "config.toml"
    path.write_text(
        '[relay]\nurl = "ws://127.0.0.1:1"\nhost = "127.0.0.1:1"\n'
        f'[daemon]\ndata_dir = "{data}"\nkeystore = "file"\n'
        f'[isolation]\nenabled = true\nagent_dir = "{agent}"\ngroup = {os.getgid()}\n',
        encoding="utf-8",
    )
    path.chmod(0o640)
    return path


def _load(path: Path) -> Config:
    return load_config(path, {"HOME": str(path.parent)})


def _as_root(monkeypatch: pytest.MonkeyPatch, changed: dict[Path, tuple[int, int]]) -> None:
    """Every stat the config check makes reports root as the owner and no
    group or other write, but the real paths in ``changed`` report their
    (mode, uid): no test here can make root's files."""

    def fake(sr: os.stat_result, path: str | None) -> os.stat_result:
        fields = list(sr)
        fields[0], fields[4] = sr.st_mode & ~0o022, 0
        key = Path(os.path.realpath(path)) if path is not None else None
        if key in changed:
            mode, uid = changed[key]
            fields[0], fields[4] = stat.S_IFMT(sr.st_mode) | mode, uid
        return os.stat_result(fields)

    monkeypatch.setattr(config_mod, "_lstat", lambda p: fake(os.lstat(p), str(p)))
    monkeypatch.setattr(
        config_mod, "_fstat", lambda fd: fake(os.fstat(fd), config_mod._fd_path(fd))
    )


type Post = Callable[[str, dict[str, Any]], Awaitable[tuple[int, dict[str, Any]]]]


def _source(path: Path) -> tuple[Config, ConfigSource]:
    return load_source(path, {"HOME": str(path.parent)})


@asynccontextmanager
async def _node_of(
    config: Config, source: ConfigSource, rng: random.Random
) -> AsyncGenerator[Post]:
    """The Rust node as a host opens it on what it read of its config, and a
    POST to its local API with the human token."""
    clock = FakeClock(datetime.fromtimestamp(NOW, UTC))
    options = Options(testing=Seeded(rng.getrandbits(63)))
    node = open_node(config, source, clock, options, holder="daemon")
    try:
        node.start()
        human = (config.data_dir / HUMAN_TOKEN_FILE).read_text(encoding="ascii").strip()

        async def post(path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            status, answer = await asyncio.to_thread(
                node.call,
                "POST",
                path,
                token=human,
                restricted_socket=False,
                body=json.dumps(body).encode(),
            )
            return status, json.loads(answer)

        yield post
    finally:
        await node.stop(flush=0)


#: A rule the human makes: a preview, then the rule with the preview's hash.
PARTNERS = {
    "action": "create",
    "name": "partners",
    "kind": "owner_domain",
    "fields": {"domains": ["example.org"]},
}


async def _rules_are_inactive(post: Post) -> None:
    status, answer = await post(f"{RULES}/preview", PARTNERS)
    assert (status, answer["code"]) == (409, "needs_isolation")


@pytest.mark.skipif(os.geteuid() == 0, reason="the mode refuses to run as root")
async def test_a_config_the_daemons_user_wrote_doesnt_turn_rules_on(
    short_dir: Path, rng: random.Random
) -> None:
    """On a same-user install the agent can write config.toml too: the
    start-up check passes for one OS user, so it can't be what lets rules in."""
    config, source = _source(_isolated_config(short_dir))
    assert config.config_root_owned is False
    assert PeerGate.from_config(config).enabled  # the start-up check passes
    async with _node_of(config, source, rng) as post:
        await _rules_are_inactive(post)


@pytest.mark.skipif(os.geteuid() == 0, reason="the mode refuses to run as root")
async def test_rules_count_with_the_mode_on_and_a_config_root_owns(
    short_dir: Path, rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    # As docs/isolation.md installs it: root:agentconnect 0640.
    path = _isolated_config(short_dir)
    _as_root(monkeypatch, {})
    config, source = _source(path)
    assert config.config_root_owned is True
    async with _node_of(config, source, rng) as post:
        status, preview = await post(f"{RULES}/preview", PARTNERS)
        assert status == 200, preview
        status, made = await post(RULES, {**PARTNERS, "hash": preview["hash"]})
        assert status == 200, made


@pytest.mark.skipif(os.geteuid() == 0, reason="the mode refuses to run as root")
async def test_a_config_swapped_after_the_read_doesnt_turn_rules_on(
    short_dir: Path, rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In a sticky directory (/tmp, /dev/shm) the daemon's user can rename a
    link to a root-owned file over its own config between the read and any
    later check by path: the check is made on what was read, and only then."""
    path = _isolated_config(short_dir)
    config, source = _source(path)
    assert config.config_root_owned is False
    other = short_dir / "root-owned.toml"
    other.write_text("", encoding="utf-8")
    other.chmod(0o640)
    link = short_dir / "swap.lnk"
    link.symlink_to(other)
    link.replace(path)
    _as_root(monkeypatch, {})  # what the swapped-in file would look like
    async with _node_of(config, source, rng) as post:
        await _rules_are_inactive(post)
    # A link as the config file never counts, even to root's file.
    assert _load(path).config_root_owned is False


@pytest.mark.parametrize(
    ("where", "mode", "uid"),
    [
        ("file", 0o660, 0),  # group-writable
        ("file", 0o646, 0),  # other-writable
        ("file", 0o640, -1),  # the daemon's user's
        ("dir", 0o775, 0),  # anyone in the group can swap the file
        ("dir", 0o1777, 0),  # sticky: the user can rename its own file into place
        ("dir", 0o755, -1),  # the daemon's user can swap the file
        ("top", 0o755, -1),  # as Homebrew's /usr/local/etc: any directory above
    ],
)
def test_a_config_the_daemons_user_can_change_doesnt_count(
    short_dir: Path, monkeypatch: pytest.MonkeyPatch, where: str, mode: int, uid: int
) -> None:
    path = _isolated_config(short_dir)
    real = Path(os.path.realpath(path))
    at = {"file": real, "dir": real.parent, "top": real.parent.parent}[where]
    _as_root(monkeypatch, {at: (mode, os.geteuid() if uid == -1 else uid)})
    assert _load(path).config_root_owned is False


def test_no_config_file_doesnt_count(tmp_path: Path) -> None:
    assert _load(tmp_path / "missing.toml").config_root_owned is False
    assert load_config(None, {"HOME": str(tmp_path)}, use_file=False).config_root_owned is False


# -- the pinned kind (ADR-007 Decision 4) ----------------------------------------


# -- --pinned-only invites (ADR-007 Decision 4) -------------------------------------------


def test_unpinning_by_identity_finds_a_pin_made_by_its_fingerprint(rng: random.Random) -> None:
    """`trust unpin <identity>` takes out the fingerprint pin that approves
    that identity, as the rule matches it, and the other way round."""
    from agentconnect import cli  # noqa: PLC0415 - the command's own matching

    def pair() -> tuple[str, str]:
        """An identity and its fingerprint, as `agentconnect status` prints them."""
        key = rng.randbytes(32)
        name = base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii")
        return "ac:v0:" + name, str(ac.fingerprint(key))

    (bob, bobs), (other, _) = pair(), pair()
    # Pins as the rule keeps them.
    by_fp: dict[str, Any] = {"fingerprint": bobs, "label": None}
    assert cli._same_pin(by_fp, cli._pin_entry(bob))
    by_id: dict[str, Any] = {"identity": bob, "label": None}
    assert cli._same_pin(by_id, cli._pin_entry(bobs))
    assert not cli._same_pin(by_fp, cli._pin_entry(other))


# -- introductions: one hop (ADR-007 Decision 5) ----------------------------------


# -- introducing (the introducer's side) --------------------------------------------
