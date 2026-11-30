"""The entry point's own steps, in this process.

``test_unusable_cwd.py`` runs the command in a child process, as a human does;
these pin what it does before the CLI is imported.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import typer

from agentconnect import cli, entry


class Process:
    """A working directory this user can or can't search, and the CLI behind it."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, searchable: bool) -> None:
        self.moves: list[str] = []
        self.ran = 0

        def getcwd() -> str:
            if not searchable and not self.moves:
                raise PermissionError(13, "Permission denied")
            return "/somewhere"

        monkeypatch.setattr(entry, "_moved", False)
        monkeypatch.setattr(os, "getcwd", getcwd)
        monkeypatch.setattr(os, "chdir", lambda path: self.moves.append(str(path)))
        monkeypatch.setattr(cli, "app", self._app)
        for name in entry.PATH_VARIABLES:
            monkeypatch.delenv(name, raising=False)

    def _app(self) -> None:
        self.ran += 1


def test_a_searchable_working_directory_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Process(monkeypatch, searchable=True)
    monkeypatch.setenv("AC_CONFIG", "config.toml")
    entry.main()
    assert (process.moves, process.ran, entry.moved()) == ([], 1, False)


def test_an_unsearchable_working_directory_is_left_for_the_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    process = Process(monkeypatch, searchable=False)
    monkeypatch.setenv("AC_CONFIG", str(tmp_path / "config.toml"))
    monkeypatch.setenv("AC_DATA_DIR", "")  # empty is unset
    entry.main()
    assert (process.moves, process.ran, entry.moved()) == (["/"], 1, True)


@pytest.mark.parametrize("name", entry.PATH_VARIABLES)
def test_a_relative_path_from_the_environment_stops_the_command_after_the_move(
    name: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    process = Process(monkeypatch, searchable=False)
    monkeypatch.setenv(name, "relative/path")
    with pytest.raises(SystemExit) as e:
        entry.main()
    assert e.value.code == 2
    assert capsys.readouterr().err == f"{name}: {entry.CANT_SEARCH}\n"
    assert process.ran == 0


def test_a_path_option_must_be_absolute_only_once_the_process_has_moved(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    relative = Path("config.toml")
    monkeypatch.setattr(entry, "_moved", False)
    assert cli.absolute_path(relative) == relative
    monkeypatch.setattr(entry, "_moved", True)
    assert cli.absolute_path(None) is None
    assert cli.absolute_path(tmp_path) == tmp_path
    assert cli.absolute_path(Path("~/config.toml")) == Path("~/config.toml")
    with pytest.raises(typer.BadParameter, match="absolute path"):
        cli.absolute_path(relative)
