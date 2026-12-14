"""Vectors of the runtime-file-keystore.json file: the file keystore
(``agentconnect.keystore.FileKeystore``, the ``keys/`` directory of a data
directory) as the Python writes it, for the Rust ``FileKeyStore``
(``runtime/tests/file_keystore_vectors.rs``).

``cases``: each secret the Python keeps, in the order it was kept: its name,
the file it is in (relative to the keystore's directory), the file's mode,
and its bytes (hex), drawn from the seed. A name kept twice holds its last
value; a deleted name has no file.

``dir_mode``: the keystore directory's mode.

``refused``: names the keystore refuses, before it touches a file.

``data_dir``: a 0.1.x data directory's ``keys/`` as the Python leaves it on a
first start and after an invite and a join (``open_keystore("file", ...)``,
``load_identity``, ``load_instance``, ``load_db_key``, then the engine's
``invite/<id>`` and ``join/<id>`` secrets): each file's name, mode and bytes,
the directory's mode, and the identity and instance they load.

``runtime_names``: a name of each pattern the Python runtime keeps
(``identity``, ``instance``, ``db_key``, ``invite/<invite_id>``,
``join/<invite_id>``), invite ids base64url as the core makes them, __
among them: every one is taken by both runtimes.

``head_double_underscore``: names with ``__`` before any ``/``, which the
Python's rule takes and the Rust refuses: the file keystore would keep
``a__b`` and ``a/b`` in one file.

``newline``: a name with a trailing newline, which the Python's name rule
takes (``$`` matches before a final newline) and the Rust refuses: no code
makes such a name.
"""

import base64
import random
import stat
import tempfile
from pathlib import Path

from agentconnect.identity import Seeded, load_db_key, load_identity, load_instance
from agentconnect.keystore import FileKeystore, KeystoreNameError, open_keystore

FILE = "runtime-file-keystore.json"

# Names the runtime keeps, and the edges of the name rule: a plain name of
# 1 and 41 characters, the characters it allows, and a scoped name whose
# part after the slash is 1 and 64 characters.
NAMES = [
    "identity",
    "instance",
    "db_key",
    "a",
    "a" + "b" * 40,
    "z0_.-9",
    "invite/AbC-12_x",
    "join/q",
    "invite/" + "Q" * 64,
    "relay.state/r-1",
]

REFUSED = [
    "",
    "Identity",
    "0name",
    "_name",
    "a" + "b" * 41,
    "invite/",
    "invite/" + "Q" * 65,
    "invite/a/b",
    "invite/a.b",
    "a b",
    "../identity",
    "invite/../x",
    "nàme",
    "/invite",
]


def _invite_id(rng: random.Random) -> str:
    """An invite id as the core makes one: 16 bytes, base64url."""
    return base64.urlsafe_b64encode(rng.randbytes(16)).rstrip(b"=").decode()


def _mode(path: Path) -> str:
    return oct(stat.S_IMODE(path.stat().st_mode))


def _data_dir(rng: random.Random, start: int) -> dict[str, object]:
    """A 0.1.x data directory's key files as the Python's own start-up and
    invite and join paths leave them."""
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "data"
        store = open_keystore("file", data)
        testing = Seeded(rng.getrandbits(63))
        identity = load_identity(store, testing)
        # The instance made at a fixed time (its certificate holds when it was
        # made), from the seed the Python's own start uses: load_instance
        # reads it, as on any start after the first.
        made = identity._create_instance_for_testing(seed=testing.derive("instance"), now=start)
        store.put("instance", made.to_secret_bytes())
        instance = load_instance(store, identity, testing)
        # The database key from the seed (the Python draws a new one from the
        # OS, which no seed reaches): load_db_key reads it, as on any start
        # after the first.
        store.put("db_key", rng.randbytes(32))
        load_db_key(store)
        store.put("invite/" + _invite_id(rng), rng.randbytes(32))
        store.put("join/" + _invite_id(rng), b"https://example.org/i/x")
        keys = data / "keys"
        files = [
            {"file": p.name, "mode": _mode(p), "data": p.read_bytes().hex()}
            for p in sorted(keys.iterdir())
        ]
        return {
            "dir_mode": _mode(keys),
            "files": files,
            "identity": identity.id,
            "instance": instance.instance_id_hex,
        }


def vectors(gen):
    rng = random.Random(gen.SEED + 9176)  # noqa: S311 - test vectors, not secrets
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp) / "data" / "keys"
        store = FileKeystore(directory)
        kept: dict[str, bytes] = {}
        for name in NAMES:
            # Lengths from empty to a database key's and past it.
            data = rng.randbytes(rng.choice([0, 1, 16, 32, 64, 97]))
            store.put(name, data)
            kept[name] = data
        # A name kept again holds its last value; a deleted one has no file.
        again = rng.randbytes(32)
        store.put("instance", again)
        kept["instance"] = again
        store.delete("join/q")
        del kept["join/q"]
        store.delete("never/kept")
        files = sorted(p.name for p in directory.iterdir())
        cases = []
        for name in NAMES:
            path = directory / name.replace("/", "__")
            if name not in kept:
                if path.exists():
                    msg = f"{name!r} was deleted but its file is left"
                    raise AssertionError(msg)
                cases.append({"name": name, "file": path.name, "deleted": True})
                continue
            if store.get(name) != kept[name]:
                msg = f"{name!r} reads back other bytes"
                raise AssertionError(msg)
            cases.append(
                {
                    "name": name,
                    "file": path.name,
                    "mode": _mode(path),
                    "data": kept[name].hex(),
                }
            )
        if files != sorted(c["file"] for c in cases if "deleted" not in c):
            msg = f"unexpected files: {files}"
            raise AssertionError(msg)
        refused = []
        for name in REFUSED:
            try:
                store.put(name, b"x")
            except KeystoreNameError:
                refused.append(name)
                continue
            msg = f"the keystore took {name!r}"
            raise AssertionError(msg)
        runtime_names = ["identity", "db_key", "instance"]
        for scope in ("invite", "join"):
            runtime_names += [f"{scope}/{_invite_id(rng)}" for _ in range(4)]
            runtime_names += [
                f"{scope}/__-_{_invite_id(rng)[4:]}",
                f"{scope}/{_invite_id(rng)[:20]}__",
            ]
        head_double = ["a__b", "db__key", "x.__y/abc"]
        for name in runtime_names + head_double:
            store.put(name, b"x")  # the Python takes every one
            store.delete(name)
        newline = "name\n"
        store.put(newline, b"x")  # taken: see the module's docstring
        store.delete(newline)
        return {
            "about": (
                "agentconnect.keystore.FileKeystore: each name's file, mode and bytes "
                "as the Python keeps them; names it refuses"
            ),
            "dir_mode": _mode(directory),
            "cases": cases,
            "refused": refused,
            "runtime_names": runtime_names,
            "head_double_underscore": head_double,
            "newline": newline,
            "data_dir": _data_dir(rng, gen.START),
        }
