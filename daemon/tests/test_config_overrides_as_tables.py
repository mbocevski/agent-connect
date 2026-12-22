"""A host's keyword overrides written into the tables, and the variables
they outrank left out, make the config the overrides make: a reader that
takes tables and an environment only (the Rust node) reads what the host
configured (``tables_with_overrides``)."""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest

from agentconnect.config import (
    OVERRIDE_KEYS,
    config_from_tables,
    load_config,
    load_source,
    tables_with_overrides,
)

FILE = {
    "relay": {"url": "wss://relay.example.org/v0/ws"},
    "daemon": {"display_name": "from-file", "adapters": ["a2a"], "keystore": "file"},
    "a2a": {"local_agent_url": "http://127.0.0.1:9000"},
}
ENV = {
    "AC_RELAY_URL": "wss://env.example.org/v0/ws",
    "AC_RELAY_HOST": "env.example.org",
    "AC_DATA_DIR": "/srv/from-env",
}

#: The overrides the MCP host and the embedded SDK give, and each one alone.
OVERRIDES: list[dict[str, Any]] = [
    {"data_dir": Path("/srv/agentconnect-mcp"), "default_adapter": "mcp", "adapters": ()},
    {
        "data_dir": Path("/srv/agentconnect-bot"),
        "default_adapter": "mcp",
        "adapters": (),
        "relay_url": "wss://flag.example.org/v0/ws",
        "relay_host": "",
        "display_name": "bot",
    },
    *(
        {name: value}
        for name, value in {
            "data_dir": Path("/srv/one"),
            "display_name": "one",
            "relay_url": "wss://one.example.org/v0/ws",
            "relay_host": "one.example.org",
        }.items()
    ),
]


@pytest.mark.parametrize("overrides", OVERRIDES)
@pytest.mark.parametrize("environ", [{}, ENV], ids=["no-env", "env"])
@pytest.mark.parametrize("data", [{}, FILE], ids=["no-file", "file"])
def test_overrides_as_tables_make_the_same_config(
    tmp_path: Path, data: dict[str, Any], environ: dict[str, str], overrides: dict[str, Any]
) -> None:
    path = tmp_path / "config.toml"
    want = config_from_tables(data, False, path, environ, **overrides)
    tables, env = tables_with_overrides(data, environ, **overrides)
    assert config_from_tables(tables, False, path, env) == want
    # The caller's tables are left as they were.
    assert data in ({}, FILE)
    assert FILE["daemon"]["adapters"] == ["a2a"]


def test_every_override_names_its_table_and_only_its_variable_goes() -> None:
    names = set(OVERRIDE_KEYS)
    assert names == {
        "data_dir",
        "display_name",
        "default_adapter",
        "adapters",
        "relay_url",
        "relay_host",
    }
    _, env = tables_with_overrides({}, {**ENV, "AC_CONFIG": "/etc/x.toml"}, display_name="x")
    assert env == {**ENV, "AC_CONFIG": "/etc/x.toml"}
    _, env = tables_with_overrides({}, ENV, data_dir=Path("/srv/x"))
    assert env == {k: v for k, v in ENV.items() if k != "AC_DATA_DIR"}


def test_a_relative_directory_is_taken_from_where_the_command_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In the tables a relative path means the file's own directory (and is
    refused in a root-owned file): the override means the working one."""
    here = tmp_path / "here"
    here.mkdir()
    monkeypatch.chdir(here)
    tables, env = tables_with_overrides({}, {}, data_dir=Path("state"))
    for root_owned in (False, True):
        read = config_from_tables(tables, root_owned, tmp_path / "conf" / "config.toml", env)
        assert read.data_dir == here / "state"


def test_the_source_of_a_config_makes_it_again(tmp_path: Path, rng: random.Random) -> None:
    # Long, so it can't turn up by chance in the temporary paths that are shown.
    password = f"password-{rng.getrandbits(128):032x}"
    path = tmp_path / "config.toml"
    path.write_text(
        f'[relay]\nurl = "wss://user:{password}@relay.example.org/v0/ws"\n'
        '[daemon]\ndisplay_name = "from-file"\n',
        encoding="utf-8",
    )
    overrides: dict[str, Any] = {
        "data_dir": tmp_path / "data",
        "default_adapter": "mcp",
        "adapters": (),
    }
    config, source = load_source(path, ENV, **overrides)
    assert config == load_config(path, ENV, **overrides)
    again = config_from_tables(source.tables, source.root_owned, source.path, source.environ)
    assert again == config
    # A URL may carry a password, and a variable anything: neither is shown.
    assert password not in repr(source)
    assert "env.example.org" not in repr(source)
    # With no file read, the path is still the one relative values are from.
    _, unread = load_source(path, ENV, use_file=False, **overrides)
    assert "relay" not in unread.tables
    assert unread.path == path


def test_an_override_no_table_says_is_refused() -> None:
    with pytest.raises(ValueError, match="no table says the override 'webhook_url'"):
        tables_with_overrides({}, {}, webhook_url="http://127.0.0.1:1/x")
