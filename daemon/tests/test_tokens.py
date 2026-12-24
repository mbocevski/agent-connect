"""The files a local token or a webhook secret is kept in."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentconnect.tokens import load_token


def test_a_token_is_made_once_and_only_its_owner_may_read_it(tmp_path: Path) -> None:
    path = tmp_path / "token"
    made = load_token(path)
    assert len(made) >= 43
    assert path.stat().st_mode & 0o777 == 0o600
    assert load_token(path) == made
    assert load_token(tmp_path / "other") != made


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620, 0o602, 0o610, 0o601])
def test_a_token_others_have_a_right_to_is_refused(tmp_path: Path, mode: int) -> None:
    path = tmp_path / "token"
    load_token(path)
    path.chmod(mode)
    with pytest.raises(PermissionError, match="token must be owned by this user with mode 0600"):
        load_token(path)


def test_another_users_token_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "token"
    load_token(path)
    owner = path.stat().st_uid
    monkeypatch.setattr("agentconnect.tokens.os.geteuid", lambda: owner + 1)
    with pytest.raises(PermissionError, match="must be owned by this user"):
        load_token(path)
