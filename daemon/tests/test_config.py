import base64
import json
import secrets
import traceback
from pathlib import Path

import pytest
from typer.testing import CliRunner

import agentconnect.config as config_module
import agentconnect_core as ac
from agentconnect.a2a_adapter import A2AOptions
from agentconnect.cli import app
from agentconnect.cli_support import EXIT_USAGE
from agentconnect.config import (
    ConfigError,
    check_callback_url,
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


def test_the_relay_host_is_canonical(tmp_path: Path) -> None:
    # SPEC 8.1.1: lower-cased, explicit port kept;
    # the relay applies the same core function to its configured host.
    env = {"HOME": str(tmp_path)}
    cfg = load_config(write(tmp_path, '[relay]\nurl = "ws://LocalHost:8080"'), environ=env)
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


RELAY = "[relay]\nurl = {url}"
WEBHOOK = "[webhook]\ncallback_url = {url}"
A2A = "[a2a]\nlocal_agent_url = {url}"
DIRECTORY_HOST = "[[directory]]\nhost = {url}"
DIRECTORY = '[[directory]]\nhost = "directory.example.org"\nkeys = ["{key}"]\nurl = {url}'


@pytest.mark.parametrize(
    ("text", "url", "shown"),
    [
        (RELAY, "http://relay.test:9/{pw}", "http://relay.test:9"),
        (RELAY, "http://relay.test?t={pw}", "http://relay.test"),
        (RELAY, "http://relay.test#{pw}", "http://relay.test"),
        (RELAY, "http://u:{pw}@relay.test:9/x", "<redacted>"),
        (RELAY, "http://u:{pw}\uff20relay.test", "<redacted>"),
        (RELAY, "http://u:a/{pw}@relay.test", "<redacted>"),
        (RELAY, "wss://u:{pw}@[relay.test", "<redacted>"),
        (RELAY, " wss://u:{pw}@relay.test", "<not a URL>"),
        (RELAY, "u:{pw}@relay.test", "<not a URL>"),
        (RELAY, "wss://relay.test:0/{pw}", "relay.test:0"),
        ("[relay]\nhost = {url}", "u:{pw}@relay.test", "<redacted>"),
        ("[relay]\nhost = {url}", "u:{pw}%40relay.test", "<redacted>"),
        (RELAY, "wss://u:{pw}/x%40relay.test", "<redacted>"),
        (RELAY, "wss://u:{pw}?x%40relay.test", "<redacted>"),
        (RELAY, "wss://u:{pw}#\uff20relay.test", "<redacted>"),
        (RELAY, "wss://u:{pw}/relay.test", "<redacted>"),
        (WEBHOOK, "ftp://u:{pw}@127.0.0.1/", "<redacted>"),
        (WEBHOOK, "ftp://127.0.0.1/{pw}", "ftp://127.0.0.1"),
        (A2A, "ftp://u:{pw}@127.0.0.1/", "<redacted>"),
        (A2A, "http://agent.test/{pw}", "http://agent.test"),
        (A2A, "http://127.0.0.1:99999/{pw}", "http://127.0.0.1:99999"),
        (DIRECTORY, "http://u:{pw}@directory.test", "<redacted>"),
        (DIRECTORY, "http://directory.test/{pw}", "http://directory.test"),
        (DIRECTORY, "https://u:{pw}@directory.test\x01", "<redacted>"),
        (DIRECTORY_HOST, "u:{pw}@directory.test", "<redacted>"),
    ],
)
def test_a_refused_url_is_shown_without_its_password(
    tmp_path: Path, text: str, url: str, shown: str
) -> None:
    pw = secrets.token_hex(8)
    key = base64.urlsafe_b64encode(ac.Identity.generate().public_key).rstrip(b"=").decode()
    path = tmp_path / "config.toml"
    path.write_text(
        text.replace("{key}", key).replace("{url}", json.dumps(url.replace("{pw}", pw)))
    )
    with pytest.raises(ConfigError) as e:
        load_config(path, environ={})
    assert repr(shown) in str(e.value)
    assert pw not in "".join(traceback.format_exception(e.value))


@pytest.mark.parametrize(
    "login",
    # The last three aren't a login to a URL parser: a password with a `/`,
    # `?` or `#` in it ends the host there.
    ["user:{pw}@", "{pw}@", ":{pw}@", "@", "u:a@{pw}@", "u:12/{pw}@", "u:12?{pw}@", "u:12#{pw}@"],
)
@pytest.mark.parametrize("source", ["file", "environment"])
def test_a_relay_url_with_a_login_is_refused(tmp_path: Path, source: str, login: str) -> None:
    pw = secrets.token_hex(8)
    url = f"wss://{login.replace('{pw}', pw)}relay.example.org/v0"
    text = RELAY.replace("{url}", json.dumps(url)) if source == "file" else ""
    path = write(tmp_path, text)
    with pytest.raises(ConfigError) as e:
        load_config(path, environ={"AC_RELAY_URL": url} if source == "environment" else {})
    assert str(e.value) == (
        "a user name or password, or an @, in relay.url (AC_RELAY_URL) isn't supported"
    )
    assert pw not in "".join(traceback.format_exception(e.value))


PERCENT = "a % in the host of relay.url (AC_RELAY_URL) isn't supported"


@pytest.mark.parametrize("host", ["", '\nhost = "relay.example.org"'])
@pytest.mark.parametrize(
    "authority",
    ["u%3A{pw}%40relay.example.org", "u:{pw}%40relay.example.org:8443", "[fe80::1%25{pw}]:8443"],
)
def test_a_relay_url_with_a_percent_in_its_host_is_refused(
    tmp_path: Path, authority: str, host: str
) -> None:
    """A login encoded whole would be looked up as the relay's name; also
    where relay.host names the host. An IPv6 zone goes with it."""
    pw = secrets.token_hex(8)
    url = f"wss://{authority.replace('{pw}', pw)}/v0"
    with pytest.raises(ConfigError) as e:
        load_config(write(tmp_path, RELAY.replace("{url}", json.dumps(url)) + host), environ={})
    assert str(e.value) == PERCENT
    assert pw not in "".join(traceback.format_exception(e.value))


def test_a_percent_after_the_relays_host_is_no_login(tmp_path: Path) -> None:
    url = "wss://relay.example.org/a%20b"
    assert load_config(write(tmp_path, RELAY.replace("{url}", json.dumps(url)))).relay_url == url


@pytest.mark.parametrize("key", ["relay", "directory"])
def test_a_host_with_a_percent_is_refused(tmp_path: Path, key: str) -> None:
    pw = secrets.token_hex(8)
    text = f'[relay]\nurl = "wss://relay.example.org"\nhost = "u%3A{pw}%40relay.example.org"'
    if key == "directory":
        text = f'[[directory]]\nhost = "u%3A{pw}%40d.example.org"\nkeys = []'
    with pytest.raises(ConfigError, match="host '<redacted>' is not a valid host") as e:
        load_config(write(tmp_path, text), environ={})
    assert pw not in str(e.value)


@pytest.mark.parametrize(
    "url",
    [
        "https://u%3A{pw}%40directory.example.org",
        "https://u:{pw}%40directory.example.org:8443",
        "http://u%3A{pw}%40localhost:8471",
        "http://[::1%25{pw}]:8471",
    ],
)
def test_a_directory_url_with_a_percent_in_its_host_is_refused(tmp_path: Path, url: str) -> None:
    """As in relay.url: a login encoded whole would be looked up as the
    directory's name."""
    pw = secrets.token_hex(8)
    key = base64.urlsafe_b64encode(ac.Identity.generate().public_key).rstrip(b"=").decode()
    shown = json.dumps(url.replace("{pw}", pw))
    text = DIRECTORY.replace("{key}", key).replace("{url}", shown)
    with pytest.raises(ConfigError) as e:
        load_config(write(tmp_path, text), environ={})
    why = "a % in the host of directory.url for directory.example.org isn't supported"
    assert str(e.value) == why
    assert pw not in "".join(traceback.format_exception(e.value))


@pytest.mark.parametrize("remote", [False, True])
@pytest.mark.parametrize("login", ["u%3A{pw}%40", "u:{pw}%40"])
def test_a_callback_url_with_a_percent_in_its_host_is_refused(
    tmp_path: Path, login: str, remote: bool
) -> None:
    pw = secrets.token_hex(8)
    text = f"""[webhook]
callback_url = "https://{login.replace("{pw}", pw)}hook.example.org/"
allow_remote = {str(remote).lower()}
"""
    with pytest.raises(ConfigError) as e:
        load_config(write(tmp_path, text), environ={})
    assert str(e.value) == "a % in the host of webhook callback_url isn't supported"
    assert pw not in "".join(traceback.format_exception(e.value))


@pytest.mark.parametrize("url", ["https://[fe80::1%25eth0]:8443/", "https://h.example.org/a%20b"])
def test_a_callback_url_may_carry_a_zone_or_an_encoded_path(url: str) -> None:
    assert check_callback_url(url, allow_remote=True) == url


@pytest.mark.parametrize(
    ("login", "why"),
    [("u:{pw}@", "or an @, in relay.url (AC_RELAY_URL) isn't supported"), ("u%3A{pw}%40", PERCENT)],
)
@pytest.mark.parametrize("command", [["daemon", "run"], ["mcp", "--agent", "bot"]])
def test_the_commands_refuse_a_relay_url_with_a_login(
    tmp_path: Path, command: list[str], login: str, why: str
) -> None:
    pw = secrets.token_hex(8)
    path = write(
        tmp_path,
        f'[relay]\nurl = "wss://{login.replace("{pw}", pw)}relay.example.org"\n'
        '[daemon]\nkeystore = "file"\n',
    )
    env = {"XDG_DATA_HOME": str(tmp_path / "data"), "AC_RELAY_URL": "", "AC_DATA_DIR": ""}
    result = CliRunner().invoke(app, [*command, "--config", str(path)], env=env)
    assert result.exit_code == EXIT_USAGE
    assert why in result.output
    assert pw not in result.output


def test_a_refused_url_from_the_environment_is_shown_without_its_password(tmp_path: Path) -> None:
    pw = secrets.token_hex(8)
    with pytest.raises(ConfigError, match="<redacted>") as e:
        load_config(
            tmp_path / "none.toml", environ={"AC_RELAY_URL": f"http://u:{pw}@relay.example.org"}
        )
    assert pw not in str(e.value)


@pytest.mark.parametrize("command", [["daemon", "run"], ["status"], ["mcp", "--agent", "bot"]])
def test_the_commands_show_a_refused_url_without_its_password(
    tmp_path: Path, command: list[str]
) -> None:
    pw = secrets.token_hex(8)
    path = write(tmp_path, f'[relay]\nurl = "http://u:{pw}@relay.example.org"\n')
    env = {"XDG_DATA_HOME": str(tmp_path / "data"), "AC_RELAY_URL": "", "AC_DATA_DIR": ""}
    result = CliRunner().invoke(app, [*command, "--config", str(path)], env=env)
    assert result.exit_code == EXIT_USAGE
    assert "got '<redacted>'" in result.output
    assert pw not in result.output
