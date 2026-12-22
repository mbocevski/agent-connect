import base64
import random
import secrets
import traceback
from pathlib import Path

import pytest

import agentconnect.config as config_module
import agentconnect_core as ac
from agentconnect.a2a_adapter import A2AOptions
from agentconnect.config import (
    ConfigError,
    config_warnings,
    default_config_path,
    default_data_dir,
    load_config,
)


def write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "config.toml"
    p.write_text(text, encoding="utf-8")
    return p


def test_defaults_follow_xdg(tmp_path: Path) -> None:
    env = {"HOME": str(tmp_path)}
    cfg = load_config(environ=env)
    assert cfg.relay_url == ""
    assert cfg.relay_host == ""
    for attempt in (cfg.require_relay, lambda: cfg.relay_ws, lambda: cfg.relay_http):
        with pytest.raises(ConfigError, match=r"relay\.url is required"):
            attempt()
    assert cfg.data_dir == tmp_path / ".local/share/agentconnect"
    assert cfg.socket_path == cfg.data_dir / "agentconnectd.sock"
    assert not cfg.auto_approve
    assert cfg.keystore == "auto"
    assert default_config_path(env) == tmp_path / ".config/agentconnect/config.toml"
    xdg = {"XDG_DATA_HOME": str(tmp_path / "d"), "XDG_CONFIG_HOME": str(tmp_path / "c")}
    assert default_data_dir(xdg) == tmp_path / "d/agentconnect"
    assert default_config_path(xdg) == tmp_path / "c/agentconnect/config.toml"


def test_relay_url_from_the_environment(tmp_path: Path) -> None:
    cfg = load_config(environ={"HOME": str(tmp_path), "AC_RELAY_URL": "wss://relay.example.org"})
    cfg.require_relay()
    assert cfg.relay_host == "relay.example.org"
    assert cfg.relay_http == "https://relay.example.org"
    assert cfg.relay_ws == "wss://relay.example.org/v0/ws"


def test_file_values_and_overrides(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        """
[relay]
url = "ws://127.0.0.1:9000"
host = "relay.test"

[daemon]
data_dir = "~/ac"
display_name = "bot"
default_adapter = "webhook"
keystore = "file"
event_retention_days = 7

[policy]
auto_approve = true

[api]
socket = "/tmp/x.sock"
tcp_port = 7787

[webhook]
callback_url = "http://127.0.0.1:8808/"
""",
    )
    env = {"HOME": str(tmp_path)}
    cfg = load_config(path, environ=env)
    assert cfg.relay_host == "relay.test"
    assert cfg.relay_http == "http://127.0.0.1:9000"
    assert cfg.display_name == "bot"
    assert cfg.default_adapter == "webhook"
    assert cfg.keystore == "file"
    assert cfg.event_retention_days == 7
    assert cfg.auto_approve
    assert cfg.api_socket == Path("/tmp/x.sock")  # noqa: S108
    assert cfg.api_tcp_port == 7787
    # Environment beats the file, keyword arguments beat both.
    env |= {"AC_RELAY_URL": "ws://localhost:1", "AC_DATA_DIR": str(tmp_path / "e")}
    cfg = load_config(path, environ=env, display_name="kw")
    assert cfg.relay_url == "ws://localhost:1"
    assert cfg.data_dir == tmp_path / "e"
    assert cfg.display_name == "kw"
    assert cfg.with_overrides(relay_rest_url="http://x/").relay_http == "http://x"
    # AC_CONFIG names the file when no path is given.
    assert load_config(environ={**env, "AC_CONFIG": str(path)}).api_tcp_port == 7787


RELATIVE = """
[daemon]
data_dir = "state"

[api]
socket = "run/api.sock"

[a2a]
local_agent_token_file = "secrets/agent-token"
card_keys_file = "../keys/cards.json"

[isolation]
agent_dir = "agent"

[listing]
card_file = "listing/card.json"
token_file = "listing/token.json"

[webhook]
callback_url = "http://127.0.0.1:8808/"
callback_socket = "run/callback.sock"
"""


def _relative_paths(path: Path, env: dict[str, str]) -> dict[str, Path | None]:
    cfg = load_config(path, environ=env)
    return {
        "data_dir": cfg.data_dir,
        "api_socket": cfg.api_socket,
        "token": cfg.a2a_local_agent_token_file,
        "keys": cfg.a2a_card_keys_file,
        "agent_dir": cfg.isolation_agent_dir,
        "card": cfg.listing_card_file,
        "listing_token": cfg.listing_token_file,
        "callback": cfg.webhook_socket,
    }


@pytest.mark.parametrize("cwd", ["elsewhere", "/"])
def test_a_relative_path_in_the_file_is_next_to_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cwd: str
) -> None:
    """From any working directory, the CLI's move to ``/`` (macOS, when the
    user can't search its working directory) included, a relative path in
    ``config.toml`` means the same file."""
    conf = tmp_path / "conf"
    conf.mkdir()
    path = write(conf, RELATIVE)
    here = tmp_path / cwd if cwd != "/" else Path("/")
    here.mkdir(exist_ok=True)
    monkeypatch.chdir(here)
    got = _relative_paths(path, {"HOME": str(tmp_path)})
    assert got == {
        "data_dir": conf / "state",
        "api_socket": conf / "run" / "api.sock",
        "token": conf / "secrets" / "agent-token",
        "keys": conf / ".." / "keys" / "cards.json",
        "agent_dir": conf / "agent",
        "card": conf / "listing" / "card.json",
        "listing_token": conf / "listing" / "token.json",
        "callback": conf / "run" / "callback.sock",
    }


@pytest.mark.parametrize(
    ("table", "key"),
    [
        ("daemon", "data_dir"),
        ("api", "socket"),
        ("a2a", "local_agent_token_file"),
        ("a2a", "card_keys_file"),
        ("isolation", "agent_dir"),
        ("isolation", "restricted_dir"),
        ("listing", "token_file"),
    ],
)
def test_a_root_owned_file_takes_no_relative_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, table: str, key: str
) -> None:
    """A root-owned ``config.toml`` (the locked mode) may sit in a directory
    the agent can write: a relative path taken from there would name a file
    the agent can swap, so it is refused. An absolute one loads."""
    monkeypatch.setattr(config_module, "_root_owned", lambda _fd: True)
    path = write(tmp_path, f'[{table}]\n{key} = "rel/x"\n')
    with pytest.raises(ConfigError, match=f"^{key}: .*absolute"):
        load_config(path, environ={"HOME": str(tmp_path)})
    write(tmp_path, f'[{table}]\n{key} = "{tmp_path / "x"}"\n')
    assert load_config(path, environ={"HOME": str(tmp_path)}).config_root_owned


def test_a_relative_config_path_is_taken_from_where_it_was_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf = tmp_path / "conf"
    conf.mkdir()
    write(conf, '[daemon]\ndata_dir = "state"\n')
    monkeypatch.chdir(tmp_path)
    cfg = load_config(Path("conf/config.toml"), environ={"HOME": str(tmp_path)})
    assert cfg.data_dir == conf / "state"


def test_absolute_and_home_paths_in_the_file_are_as_written(tmp_path: Path) -> None:
    path = write(tmp_path, '[daemon]\ndata_dir = "~/ac"\n\n[api]\nsocket = "/run/ac/api.sock"\n')
    cfg = load_config(path, environ={"HOME": str(tmp_path)})
    assert cfg.data_dir == Path("~/ac").expanduser()
    assert cfg.api_socket == Path("/run/ac/api.sock")


def test_a_path_from_the_environment_is_not_moved_next_to_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the file's values are its own: ``AC_DATA_DIR`` keeps its meaning
    (relative to where the command runs)."""
    conf = tmp_path / "conf"
    conf.mkdir()
    path = write(conf, RELATIVE)
    monkeypatch.chdir(tmp_path)
    cfg = load_config(path, environ={"HOME": str(tmp_path), "AC_DATA_DIR": "from-env"})
    assert cfg.data_dir == Path("from-env")


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ('[relay]\nurl = "http://x"', "ws:// or wss://"),
        ('[relay]\nurl = "ws://relay.example"', "loopback"),
        ('[daemon]\nkeystore = "vault"', "keystore"),
        ("[daemon]\nevent_retention_days = 0", "event_retention_days"),
        ("[daemon]\nevent_retention_days = 366", "event_retention_days"),
        ("[api]\ntcp_port = 70000", "tcp_port"),
        ("[api]\ntcp_port = true", "tcp_port must be int"),
        ('[policy]\nauto_approve = "yes"', "auto_approve"),
        ('relay = "x"', r"\[relay\] must be a table"),
        ("[relay", "config.toml"),
        ('[relay]\nhost = "me@relay.test"', "not a valid host"),
        ('[relay]\nhost = "relay.test:0"', "not a valid host"),
        ('[a2a]\nlocal_agent_url = "ftp://agent"', "http:// or https://"),
        ('[a2a]\nlocal_agent_url = "http://[::1/"', "not a valid URL"),
        ("[a2a]\nfacade_port = 70000", "facade_port"),
        ("[sdk]\nhandler_timeout_secs = 0", "handler_timeout_secs"),
        ("[sdk]\nhandler_timeout_secs = 3601", "handler_timeout_secs"),
        ("[sse]\nretention_secs = 59", "retention_secs"),
        (
            '[[directory]]\nhost = "directory.example.org"\nkeys = ["abcde"]',
            "unpadded base64url",
        ),
        ("[a2a]\ncontext_messages = 101", "context_messages"),
        ("[a2a]\nreply_timeout = 0", "reply_timeout"),
        ("[a2a]\nreply_timeout = true", "reply_timeout"),
        ("[a2a]\nreply_timeout = 1.5", "reply_timeout"),
        ('a2a = "x"', r"\[a2a\] must be a table"),
    ],
)
def test_invalid_values_are_rejected(tmp_path: Path, text: str, match: str) -> None:
    with pytest.raises(ConfigError, match=match):
        load_config(write(tmp_path, text), environ={"HOME": str(tmp_path)})


RELAY = '[relay]\nurl = "{url}"'
WEBHOOK = '[webhook]\ncallback_url = "{url}"'
REMOTE_WEBHOOK = WEBHOOK + "\nallow_remote = true"
AGENT = '[a2a]\nlocal_agent_url = "{url}"'
DIRECTORY = '[[directory]]\nhost = "directory.example.org"\nkeys = ["{key}"]\nurl = "{url}"'
REST = "/{s}?token={s}#{s}"
#: What each setting is called in its errors, and one URL for each reason to
#: refuse it; ``{s}`` is a secret.
REFUSED_URLS = [
    (RELAY, "relay url", " wss://u:{s}@relay.example.org" + REST),
    (RELAY, "relay url", "wss://u:{s}@[::1" + REST),
    (RELAY, "relay url", "wss://u:{s}@relay\u2100.example.org" + REST),  # refused by urlsplit
    (RELAY, "relay url", "https://u:{s}@relay.example.org" + REST),
    (RELAY, "relay url", "{s}://relay.example.org" + REST),
    (RELAY, "relay url", "u:{s}@relay.example.org" + REST),
    (RELAY, "relay url", "wss://" + REST),
    (RELAY, "ws://", "ws://u:{s}@relay.example.org" + REST),
    (RELAY, "relay's host", "wss://u:{s}@relay.example.org:{s}" + REST),
    (RELAY, "relay's host", "wss://u:{s}/x@relay.example.org" + REST),
    (WEBHOOK, "webhook callback_url", "http://u:{s}@127.0.0.1" + REST + " "),
    (WEBHOOK, "webhook callback_url", "http://u:{s}@127.0.0.1]" + REST),
    (WEBHOOK, "webhook callback_url", "ftp://u:{s}@127.0.0.1" + REST),
    (WEBHOOK, "webhook callback_url", "http://u:{s}@127.0.0.1" + REST),
    (WEBHOOK, "webhook callback_url", "https://hooks.example.org" + REST),
    (REMOTE_WEBHOOK, "webhook callback_url", "http://hooks.example.org" + REST),
    (AGENT, "a2a.local_agent_url", " http://u:{s}@127.0.0.1" + REST),
    (AGENT, "a2a.local_agent_url", "http://u:{s}@[::1" + REST),
    (AGENT, "a2a.local_agent_url", "ftp://u:{s}@127.0.0.1" + REST),
    (AGENT, "a2a.local_agent_url", "http://u:{s}@127.0.0.1" + REST),
    (AGENT, "a2a.local_agent_url", "http://agent.example.org" + REST),
    (AGENT, "a2a.local_agent_url", "http://127.0.0.1:{s}" + REST),
    (DIRECTORY, "directory.url", " https://u:{s}@directory.example.org" + REST),
    (DIRECTORY, "directory.url", "https://u:{s}@[::1" + REST),
    (DIRECTORY, "directory.url", "http://u:{s}@directory.example.org" + REST),
    (DIRECTORY, "directory.url", "https://u:{s}@directory.example.org"),
    (DIRECTORY, "directory.url", "https://directory.example.org?token={s}"),
    (DIRECTORY, "directory.url", "https://directory.example.org#{s}"),
    (DIRECTORY, "directory.url", "https://directory.example.org/{s}"),
]


@pytest.mark.parametrize(("table", "named", "url"), REFUSED_URLS)
def test_a_refused_url_is_not_shown(
    tmp_path: Path, rng: random.Random, table: str, named: str, url: str
) -> None:
    """A URL may carry a password or a token, and the error goes to a log:
    neither its text, nor what it came from, nor its traceback has any."""
    secret = f"pw{rng.randbytes(12).hex()}"
    dk = ac.DirectoryKey._generate_for_testing(rng.getrandbits(63))
    key = base64.urlsafe_b64encode(dk.public_key).rstrip(b"=").decode()
    path = write(tmp_path, table.format(url=url.format(s=secret), key=key))
    with pytest.raises(ConfigError) as refused:
        load_config(path, environ={"HOME": str(tmp_path)})
    assert named in str(refused.value)
    shown = "".join(traceback.format_exception(refused.value))
    error: BaseException | None = refused.value
    while error is not None:
        shown += repr(error)
        error = error.__cause__ or error.__context__
    assert secret not in shown.lower()


def test_a_url_put_where_a_host_belongs_is_not_shown(tmp_path: Path, rng: random.Random) -> None:
    secret = f"pw{rng.randbytes(12).hex()}"
    url = f"https://u:{secret}@example.org/{secret}"
    directory = write(tmp_path, f'[[directory]]\nhost = "{url}"\nkeys = []')
    home = {"HOME": str(tmp_path)}
    for path, env, named in (
        (None, home | {"AC_RELAY_HOST": url}, "relay's host"),
        (directory, home, r"directory\.host"),
    ):
        with pytest.raises(ConfigError, match=named) as refused:
            load_config(path, environ=env)
        assert secret not in "".join(traceback.format_exception(refused.value))
        assert refused.value.__context__ is None


def test_the_relay_host_is_canonical(tmp_path: Path) -> None:
    # SPEC 8.1.1: lower-cased, explicit port kept, userinfo never included;
    # the relay applies the same core function to its configured host.
    env = {"HOME": str(tmp_path)}
    cfg = load_config(write(tmp_path, '[relay]\nurl = "ws://User@LocalHost:8080"'), environ=env)
    assert cfg.relay_host == "localhost:8080"
    cfg = load_config(write(tmp_path, '[relay]\nhost = "Relay.TEST:8443"'), environ=env)
    assert cfg.relay_host == "relay.test:8443"


def test_the_a2a_section(tmp_path: Path) -> None:
    env = {"HOME": str(tmp_path)}
    assert not load_config(environ=env).a2a_enabled
    token = tmp_path / "agent-token"
    secret = secrets.token_urlsafe(16)
    token.write_text(secret + "\n", encoding="utf-8")
    keys = tmp_path / "keys.json"
    keys.write_text('{"keys": [{"kty": "oct", "kid": "sym", "k": "AA"}, "junk"]}')
    text = (
        "[a2a]\n"
        'local_agent_url = "http://127.0.0.1:9999/"\n'
        f'local_agent_token_file = "{token}"\n'
        f'card_keys_file = "{keys}"\n'
        "facade_port = 8765\n"
        "context_messages = 5\n"
        "frame_text = false\n"
        "reply_timeout = 30\n"
    )
    cfg = load_config(write(tmp_path, text), environ=env)
    assert cfg.a2a_enabled
    assert cfg.a2a_local_agent_url == "http://127.0.0.1:9999/"
    assert cfg.a2a_facade_port == 8765
    assert cfg.a2a_reply_timeout == 30
    options = A2AOptions.from_config(cfg)
    assert options.local_agent_token == secret
    assert options.card_keys == {}  # symmetric keys are refused
    assert options.facade_port == 8765
    assert (options.context_messages, options.frame_text) == (5, False)
    assert secret not in repr(options)
    off = load_config(write(tmp_path, "[a2a]\n"), environ=env)
    assert not off.a2a_enabled
    assert A2AOptions.from_config(off).facade_port is None
    assert A2AOptions.from_config(off).local_agent_url is None
    assert A2AOptions.from_config(load_config(environ=env)).local_agent_url is None


# -- several adapters (daemon.adapters) --------------------------------------------


BASE = '[relay]\nurl = "ws://127.0.0.1:9000"\n[webhook]\ncallback_url = "http://127.0.0.1:8808/"\n'


def test_adapters_lists_every_adapter_a_group_delivers_to(tmp_path: Path) -> None:
    text = BASE + '[a2a]\nfacade_port = 8811\n[daemon]\nadapters = ["a2a", "webhook"]\n'
    cfg = load_config(write(tmp_path, text), environ={"HOME": str(tmp_path)})
    assert cfg.adapters == ("a2a", "webhook")
    assert cfg.adapter_names == ("a2a", "webhook")


def test_default_adapter_is_a_one_element_list(tmp_path: Path) -> None:
    env = {"HOME": str(tmp_path)}
    cfg = load_config(write(tmp_path, BASE + '[daemon]\ndefault_adapter = "sse"\n'), environ=env)
    assert (cfg.adapters, cfg.adapter_names) == ((), ("sse",))
    assert load_config(write(tmp_path, BASE), environ=env).adapter_names == ()
    none = load_config(write(tmp_path, BASE + '[daemon]\ndefault_adapter = "none"\n'), environ=env)
    assert none.adapter_names == ()


@pytest.mark.parametrize(
    ("daemon", "message"),
    [
        ('adapters = ["sse"]\ndefault_adapter = "sse"', "not both"),
        ('adapters = ["carrier-pigeon"]', "unknown adapter"),
        ('default_adapter = "carrier-pigeon"', "unknown adapter"),
        ('adapters = ["sse", "sse"]', "more than once"),
        ('adapters = "sse"', "list"),
        ('adapters = ["none"]', "unknown adapter"),
        ('adapters = ["a2a"]', "needs a2a"),
    ],
)
def test_bad_adapter_lists_are_refused(tmp_path: Path, daemon: str, message: str) -> None:
    path = write(tmp_path, BASE + "[daemon]\n" + daemon + "\n")
    with pytest.raises(ConfigError, match=message):
        load_config(path, environ={"HOME": str(tmp_path)})


def test_a_listed_webhook_needs_its_url(tmp_path: Path) -> None:
    path = write(tmp_path, '[daemon]\nadapters = ["webhook"]\n')
    with pytest.raises(ConfigError, match=r"needs webhook\.callback_url"):
        load_config(path, environ={"HOME": str(tmp_path)})


def test_an_unlisted_a2a_adapter_is_warned_about(tmp_path: Path) -> None:
    text = BASE + '[a2a]\nfacade_port = 8811\n[daemon]\nadapters = ["webhook"]\n'
    cfg = load_config(write(tmp_path, text), environ={"HOME": str(tmp_path)})
    (warning,) = config_warnings(cfg)
    assert "a2a" in warning
    listed = load_config(
        write(tmp_path, BASE + '[a2a]\nfacade_port = 8811\n[daemon]\nadapters = ["a2a"]\n'),
        environ={"HOME": str(tmp_path)},
    )
    assert config_warnings(listed) == []
