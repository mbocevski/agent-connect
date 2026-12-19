"""Vectors of the runtime-keyring-keystore.json file: the OS-keyring keystore
(``agentconnect.keystore.KeyringKeystore``) as the Python addresses and
encodes its entries, for the Rust ``KeyringKeyStore``
(``runtime/src/platform/keyring_keystore/tests.rs``).

``scopes``: a data directory's path as ``open_keystore`` passes it
(``str(data_dir.resolve())``) and the scope it gives the keystore's user
names.

``entries``: for one scope, each secret kept, in the order it was kept:
its name, and what the Python asked the keyring backend to store (service,
user name and the password text as `stored`), drawn from the seed. A name kept twice holds
its last password; a deleted name has none.
"""

import random
from pathlib import Path
from typing import override

import keyring.backend
import keyring.errors

from agentconnect.keystore import SERVICE, KeyringKeystore

FILE = "runtime-keyring-keystore.json"

DATA_DIRS = [
    "/home/user/.local/share/agentconnect",
    "/var/lib/agentconnect",
    "/Users/user/Library/Application Support/agentconnect",
    "/srv/agent connect/data",
    "/home/usér/agentconnect",
]


class _Recording(keyring.backend.KeyringBackend):
    """A keyring backend that keeps what it is given, in memory."""

    priority = 1

    def __init__(self) -> None:
        super().__init__()
        self.kept: dict[tuple[str, str], str] = {}

    @override
    def get_password(self, service: str, username: str) -> str | None:
        return self.kept.get((service, username))

    @override
    def set_password(self, service: str, username: str, password: str) -> None:
        self.kept[(service, username)] = password

    @override
    def delete_password(self, service: str, username: str) -> None:
        if self.kept.pop((service, username), None) is None:
            raise keyring.errors.PasswordDeleteError(username)


def vectors(gen):
    rng = random.Random(gen.SEED + 9177)  # noqa: S311 - test vectors, not secrets
    scopes = []
    for path in DATA_DIRS:
        backend = _Recording()
        KeyringKeystore(path, backend).put("identity", b"x")
        ((service, user),) = backend.kept
        scopes.append({"data_dir": path, "service": service, "scope": user.split("/")[0]})
    backend = _Recording()
    store = KeyringKeystore(DATA_DIRS[0], backend)
    names = ["identity", "instance", "db_key", "invite/q-_x9", "join/AbC__d"]
    entries = []
    for name in names:
        data = rng.randbytes(rng.choice([0, 1, 16, 32, 64]))
        store.put(name, data)
        if store.get(name) != data:
            msg = f"{name!r} reads back other bytes"
            raise AssertionError(msg)
    store.put("instance", rng.randbytes(32))
    store.delete("join/AbC__d")
    store.delete("never/kept")
    for name in names:
        user = f"{scopes[0]['scope']}/{name}"
        password = backend.kept.get((SERVICE, user))
        entries.append({"name": name, "service": SERVICE, "user": user, "stored": password})
    if Path(DATA_DIRS[0]).name != "agentconnect":
        msg = "the first data directory changed"
        raise AssertionError(msg)
    return {
        "about": (
            "agentconnect.keystore.KeyringKeystore: the scope each data directory gives, "
            "and the service, user and password text kept for each name"
        ),
        "scopes": scopes,
        "entries": entries,
    }
