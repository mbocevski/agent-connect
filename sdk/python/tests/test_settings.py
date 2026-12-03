"""Where the SDK looks for a separate daemon (attach mode): the config file,
``AC_DATA_DIR`` and the XDG defaults."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentconnect.sockets import bind_path
from agentconnect_sdk import AgentConnectError
from agentconnect_sdk.settings import load_settings


def test_a_broken_config_file_is_a_bad_config(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text("[daemon\n", encoding="utf-8")
    with pytest.raises(AgentConnectError) as e:
        load_settings(config_path=config, environ={"HOME": str(tmp_path)})
    assert e.value.code == "bad_config"


def test_the_data_directory_comes_from_the_environment_then_the_config(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(f'[daemon]\ndata_dir = "{tmp_path / "configured"}"\n', encoding="utf-8")
    env = {"HOME": str(tmp_path), "AC_DATA_DIR": str(tmp_path / "env")}
    assert load_settings(config_path=config, environ=env).data_dir == tmp_path / "env"
    home = {"HOME": str(tmp_path)}
    assert load_settings(config_path=config, environ=home).data_dir == tmp_path / "configured"
    missing = tmp_path / "missing.toml"
    default = load_settings(config_path=missing, environ=home).data_dir
    assert default == tmp_path / ".local/share/agentconnect"
    xdg = {"HOME": str(tmp_path), "XDG_DATA_HOME": str(tmp_path / "xdg")}
    assert load_settings(config_path=missing, environ=xdg).data_dir == tmp_path / "xdg/agentconnect"


def test_the_callback_socket_comes_from_the_config(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('[webhook]\ncallback_socket = "~/hook.sock"\n', encoding="utf-8")
    settings = load_settings(config_path=config, environ={"HOME": str(tmp_path)})
    assert settings.callback_socket == Path("~/hook.sock").expanduser()
    assert settings.callback_url is None


def test_relative_paths_in_the_config_are_next_to_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As the daemon reads them (``agentconnect.config``): a relative path in
    ``config.toml`` is taken from the file's directory, wherever the agent
    runs, so it finds the daemon's socket where the daemon put it."""
    conf = tmp_path / "conf"
    conf.mkdir()
    config = conf / "config.toml"
    config.write_text(
        '[daemon]\ndata_dir = "state"\n\n[api]\nsocket = "run/api.sock"\n\n'
        '[webhook]\ncallback_socket = "run/hook.sock"\n',
        encoding="utf-8",
    )
    monkeypatch.chdir("/")
    settings = load_settings(config_path=config, environ={"HOME": str(tmp_path)})
    assert settings.data_dir == conf / "state"
    assert settings.socket == bind_path(conf / "run" / "api.sock")
    assert settings.callback_socket == conf / "run" / "hook.sock"
    # The environment's AC_DATA_DIR keeps its own meaning.
    env = {"HOME": str(tmp_path), "AC_DATA_DIR": "from-env"}
    assert load_settings(config_path=config, environ=env).data_dir == Path("from-env")
