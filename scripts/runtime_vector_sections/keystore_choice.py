"""Vectors of the runtime-keystore-choice.json file: which keystore the
Python's ``open_keystore`` (``agentconnect.keystore``) opens for each
``daemon.keystore`` kind, with a usable OS keyring and without one, for the
Rust ``pick_keystore`` (``runtime/src/platform/open_keystore.rs``).

Each case gives the kind and whether a keyring is usable. A usable one is a
backend of priority 1 outside the fail and null modules; an unusable one is
``keyring.backends.fail.Keyring``. It records the keystore the Python
opened (its ``kind``: ``file`` or ``keyring``), or the error it raised.
"""

import tempfile
from pathlib import Path
from typing import Any, override

import keyring.backend
import keyring.backends.fail

from agentconnect.keystore import KeystoreError, open_keystore

FILE = "runtime-keystore-choice.json"

# The three kinds the config takes, then kinds it refuses: open_keystore's
# own refusal is recorded too, should one reach it.
KINDS = ["auto", "file", "keyring", "memory", "", "AUTO", "volatile"]


class _Usable(keyring.backend.KeyringBackend):
    """A keyring backend the Python takes as usable; it keeps nothing."""

    priority = 1

    @override
    def get_password(self, service: str, username: str) -> str | None:
        return None

    @override
    def set_password(self, service: str, username: str, password: str) -> None:
        return

    @override
    def delete_password(self, service: str, username: str) -> None:
        return


def _case(kind: str, usable: bool) -> dict[str, Any]:
    backend = _Usable() if usable else keyring.backends.fail.Keyring()
    with tempfile.TemporaryDirectory() as d:
        try:
            store = open_keystore(kind, Path(d), backend)
        except KeystoreError as e:
            return {"kind": kind, "usable": usable, "error": str(e)}
        return {"kind": kind, "usable": usable, "opened": store.kind}


def vectors(gen: Any) -> dict[str, Any]:
    del gen  # nothing drawn: the cases are every kind with and without a keyring
    return {
        "about": "which keystore open_keystore opens for each kind, with a keyring and without",
        "cases": [_case(kind, usable) for kind in KINDS for usable in (True, False)],
    }
