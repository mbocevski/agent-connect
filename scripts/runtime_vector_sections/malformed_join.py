"""Vectors of the runtime-malformed-join.json file: what the human is told of
a malformed join request or Welcome, as the Python engine tells it
(``Engine._malformed_join`` with ``_malformed_invite`` and ``_lenient_b64``),
for ``runtime/src/joins/malformed.rs`` (``runtime/tests/malformed_join_vectors.rs``).

``lenient``: seeded ``ct`` values (base64url spelled with padding, whitespace
and stray characters, letters outside ASCII, lengths no base64 has, values
that aren't text) and what ``_lenient_b64`` reads of each, as hex, or null.

``cases``: an envelope's kind, its problem and ``ct``, the time, the invites
this instance created and its pending joins (each with the invite URL its
keystore keeps, as hex, or none), whether the store or the keystore fails,
and the one event raised: ``relay_misbehaviour`` with no group, its cause and
data. A Welcome's ``ct`` is a real wrapped Welcome from
``testdata/invite-kdf.json``, so a pending join's invite opens it.
"""

import asyncio
import base64
import json
import random
import types
from pathlib import Path
from typing import Any

from agentconnect.runtime.engine import Engine, _lenient_b64

FILE = "runtime-malformed-join.json"

ROOT = Path(__file__).resolve().parents[2]
RELAY = "relay.example.org"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _spelled(rng: random.Random, raw: bytes) -> Any:
    """``raw`` as base64url, spelled in one of the ways a relay might."""
    text = _b64(raw)
    at = rng.randrange(len(text) + 1)
    stray = rng.choice([" ", "\n", "\t", "!", "☃", "."])
    return rng.choice(
        [
            text,
            base64.urlsafe_b64encode(raw).decode(),  # padded
            text[:at] + stray + text[at:],
            base64.b64encode(raw).decode(),  # the standard alphabet's + and /
            " " + text + "==",
        ]
    )


def _lenient(rng: random.Random) -> list[dict[str, Any]]:
    values: list[Any] = [
        "",
        "aGk",
        "aGk=",
        "a G\nk==",
        "aGl",
        "aGk_a",
        "aGké",
        "a☃Gk",
        "٣٣٣٣",
        "====",
        3,
        None,
        ["aGk"],
    ]
    for _ in range(12):
        raw = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 24)))
        values.append(_spelled(rng, raw))
    out = []
    for value in values:
        decoded = _lenient_b64(value)
        out.append({"value": value, "hex": None if decoded is None else decoded.hex()})
    return out


def _engine(case: dict[str, Any], emitted: list[dict[str, Any]]) -> Any:
    def invite(invite_id: str) -> dict[str, Any] | None:
        if case["store_fails"]:
            raise OSError("store")
        return {"invite_id": invite_id} if invite_id in case["invites"] else None

    def pending_joins() -> list[dict[str, Any]]:
        if case["store_fails"]:
            raise OSError("store")
        return [{"invite_id": p["invite_id"]} for p in case["pending"]]

    def get(name: str) -> bytes | None:
        if case["keystore_fails"]:
            raise OSError("keystore")
        for p in case["pending"]:
            if name == f"join/{p['invite_id']}" and p["url_hex"] is not None:
                return bytes.fromhex(p["url_hex"])
        return None

    async def emit(group_id: str | None, kind: str, *, cause: str | None = None, **data: Any):
        emitted.append({"group_id": group_id, "kind": kind, "cause": cause, "data": data})

    engine: Any = types.SimpleNamespace(
        store=types.SimpleNamespace(invite=invite, pending_joins=pending_joins),
        keystore=types.SimpleNamespace(get=get),
        now=lambda: case["now"],
        emit=emit,
    )
    engine._malformed_invite = lambda kind, raw: Engine._malformed_invite(engine, kind, raw)
    return engine


def _invites() -> list[dict[str, Any]]:
    """The invites of ``testdata/invite-kdf.json``: id, URL, wrapped Welcome."""
    kdf = json.loads((ROOT / "testdata" / "invite-kdf.json").read_text())
    out = []
    for c in kdf["cases"]:
        invite_id = _b64(bytes.fromhex(c["invite_id"]))
        secret = _b64(bytes.fromhex(c["invite_secret"]))
        url = f"https://{RELAY}/i/{invite_id}#v=0&s={secret}"
        wrapped = bytes.fromhex(c["wrapped_welcome"]["wrapped"])
        out.append({"invite_id": invite_id, "url": url, "wrapped": wrapped})
    return out


def _request(invite_id: Any) -> bytes:
    return json.dumps({"invite_id": invite_id, "display_name": "Jo"}).encode()


def _cases(rng: random.Random, start: int) -> list[dict[str, Any]]:
    kdf = _invites()
    ours = [_b64(bytes(rng.randrange(256) for _ in range(16))) for _ in range(3)]
    stranger = _b64(bytes(rng.randrange(256) for _ in range(16)))
    url = lambda i: kdf[i]["url"].encode().hex()  # noqa: E731
    cases: list[dict[str, Any]] = []

    def add(kind: str, ct: Any, **over: Any) -> None:
        case: dict[str, Any] = {
            "kind": kind,
            "problem": over.get("problem", rng.choice(["ct", "msg_id", "sender", "kind"])),
            "now": over.get("now", start + rng.randrange(0, 4 * 3600)),
            "env": {"kind": kind, "msg_id": "m", "sender": "s"},
            "invites": over.get("invites", ours),
            "pending": over.get("pending", []),
            "store_fails": over.get("store_fails", False),
            "keystore_fails": over.get("keystore_fails", False),
        }
        if ct is not ...:
            case["env"]["ct"] = ct
        cases.append(case)

    # Join requests: one of ours, however spelled; a stranger's; a request
    # that names none; a ct that isn't base64 or isn't text.
    for invite_id in ours:
        add("join_request", _spelled(rng, _request(invite_id)))
    add("join_request", _spelled(rng, _request(stranger)))
    add("join_request", _spelled(rng, _request("été")))
    add("join_request", _spelled(rng, _request(7)))
    add("join_request", _spelled(rng, b"[1, 2]"))
    add("join_request", _spelled(rng, b"not json"))
    add("join_request", "aGk_a")
    add("join_request", 12)
    add("join_request", ...)
    add("join_request", _b64(_request(ours[0])), store_fails=True)
    # The same invite later in the same window, and in the next one.
    add("join_request", _b64(_request(ours[1])), now=start + 3600 * 5)
    add("join_request", _b64(_request(ours[1])), now=start + 3600 * 5 + 3599)
    add("join_request", _b64(_request(ours[1])), now=start + 3600 * 6)
    # Welcomes: a pending join's invite opens it, past one with no URL and
    # one whose invite doesn't open it; none does; a URL that doesn't parse
    # or isn't UTF-8 stops the search; the keystore or the store fails.
    pending = [
        {"invite_id": ours[0], "url_hex": None},
        {"invite_id": kdf[1]["invite_id"], "url_hex": url(1)},
        {"invite_id": kdf[0]["invite_id"], "url_hex": url(0)},
    ]
    add("welcome_wrapped", _spelled(rng, kdf[0]["wrapped"]), pending=pending)
    add("welcome_wrapped", _spelled(rng, kdf[1]["wrapped"]), pending=pending)
    add("welcome_wrapped", _spelled(rng, kdf[2]["wrapped"]), pending=pending)
    add("welcome_wrapped", "", pending=pending)
    add("welcome_wrapped", ..., pending=pending)
    add("welcome_wrapped", _b64(kdf[0]["wrapped"]), pending=[])
    for bad in [b"not a url", b"\xff\xfe", f"http://{RELAY}/i/x#v=0".encode()]:
        add(
            "welcome_wrapped",
            _b64(kdf[0]["wrapped"]),
            pending=[{"invite_id": ours[2], "url_hex": bad.hex()}, *pending],
        )
    add("welcome_wrapped", _b64(kdf[0]["wrapped"]), pending=pending, keystore_fails=True)
    add("welcome_wrapped", _b64(kdf[0]["wrapped"]), pending=pending, store_fails=True)
    # A Welcome's invite is matched by its secret, never by an id it names.
    add("welcome_wrapped", _b64(_request(ours[0])), pending=pending)
    for case in cases:
        emitted: list[dict[str, Any]] = []
        engine = _engine(case, emitted)
        asyncio.run(Engine._malformed_join(engine, case["env"], case["kind"], case["problem"]))
        (case["event"],) = emitted
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 9300)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "Engine._malformed_join, _malformed_invite and _lenient_b64 as the Python "
            "runtime answers them"
        ),
        "lenient": _lenient(rng),
        "cases": _cases(rng, gen.START),
    }
