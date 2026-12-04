"""Write the discovery vectors: what the Python runtime's discovery modules
answer for a fixed set of inputs, so the Rust runtime (ADR-011, phase 2f) can
be checked against them.

* ``testdata/runtime-directory.json``: the directory client
  (``agentconnect.directory_client``): ``clean_detail``, ``owner_state``,
  the errors' classification, and what ``publish``, ``withdraw`` and
  ``fetch_listing`` send and make of each answer, driven through the real
  client over a mock HTTP transport (``runtime/tests/directory_vectors.rs``).
* ``testdata/runtime-ownerfile.json``: ``agentconnect.ownerfile``'s
  ``public_addresses``: which addresses a host named by untrusted text may
  be dialled at, and what is looked up (``runtime/tests/ownerfile_vectors.rs``).
* ``testdata/runtime-listings.json``: the store's listings and doors
  (``agentconnect.store``), call by call on a copy of the data-directory
  fixture, with the rows as stored (``runtime/tests/listings_vectors.rs``).

``daemon/tests/test_discovery_vectors.py`` recomputes every answer, so the
files can't drift from the Python.

usage: gen_discovery_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import random
import shutil
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

import agentconnect_core as ac
from agentconnect.config import ConfigError, DirectoryConfig, _directory_url
from agentconnect.directory_client import (
    DIRECTORY_CODES,
    MAX_ANSWER_BYTES,
    OWNER_STATES,
    REQUEST_TIMEOUT_SECS,
    TRANSIENT_CODES,
    DirectoryClient,
    DirectoryError,
    clean_detail,
    owner_state,
)
from agentconnect.ownerfile import (
    FETCH_TIMEOUT_SECS,
    HTTPS_PORT,
    OwnerFileFetcher,
    public_addresses,
)

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

ROOT = Path(__file__).resolve().parents[1]
DIRECTORY_OUT = ROOT / "testdata" / "runtime-directory.json"
OWNERFILE_OUT = ROOT / "testdata" / "runtime-ownerfile.json"
LISTINGS_OUT = ROOT / "testdata" / "runtime-listings.json"
SEED = 2026_12_04
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start

# Characters of every general category clean_detail tells apart: controls
# (Cc), format (Cf), private use (Co), unassigned (Cn, assigned in no
# Unicode version either runtime knows), and letters, marks, symbols,
# spaces and an emoji past the BMP that it keeps.
DETAIL_ALPHABET = [
    "a",
    "Z",
    " ",
    "\t",
    "\n",
    "\x00",
    "\x1b",
    "\x7f",
    "\x85",
    "\xad",
    "\u200b",
    "\u200e",
    "\u2028",
    "\u2029",
    "\u202e",
    "\u2066",
    "\ufeff",
    "\ufff9",
    "\ue000",
    "\U000f0000",
    "\u0378",
    "\uffff",
    "\U0010fffe",
    "\xe9",
    "\u0301",
    "\xa0",
    "\u3000",
    "\xdf",
    "\U0001f600",
    "\U000e0001",
    "\U0001d173",
]
# Names of the header fields the client chooses; httpx adds its own
# (host, user-agent, connection, content-length), which aren't ported.
CHOSEN_HEADERS = ("accept", "accept-encoding", "content-type")
URLS = ("https://directory.example.org", "http://127.0.0.1:8471")
STATUSES = (200, 201, 202, 204, 299, 300, 301, 302, 304, 307, 399, 400, 404, 409, 410, 413, 429)
STATUSES_5XX = (500, 502, 503, 599)
CONTENT_TYPES = (
    None,
    "application/json",
    "application/json; charset=utf-8",
    " Application/JSON ;x=y",
    "application/jsonx",
    "text/plain",
    "application/problem+json",
    "",
)
ENCODINGS = (None, "identity", " IDENTITY ", "Identity", "gzip", "br", "identity, gzip", "")


def _b64(data: bytes) -> str:
    """Unpadded base64url, as the protocol and the core write it."""
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _detail(rng: random.Random, longest: int = 12) -> str:
    return "".join(rng.choice(DETAIL_ALPHABET) for _ in range(rng.randint(0, longest)))


def detail_cases(rng: random.Random) -> list[dict[str, Any]]:
    texts = ["", "plain", "x" * 200, "x" * 201, "\U0001f600" * 201, "é" * 199 + "\x00\x01"]
    texts += [c * 3 for c in DETAIL_ALPHABET]
    texts += [_detail(rng) for _ in range(60)]
    texts += [_detail(rng, 260) for _ in range(4)]
    return [{"text": t, "clean": clean_detail(t)} for t in texts]


def owner_state_cases() -> list[dict[str, Any]]:
    values: list[Any] = [*sorted(OWNER_STATES), "Verified", "verified ", "", "unknown", 1, True]
    values += [None, [], {}, ["verified"], 1.5]
    cases: list[dict[str, Any]] = [{"answer": {}, "state": owner_state({})}]
    cases += [
        {"answer": {"owner_state": v}, "state": owner_state({"owner_state": v})} for v in values
    ]
    return cases


def _error(e: DirectoryError) -> dict[str, Any]:
    return {
        "code": e.code,
        "status": e.status,
        "detail": e.detail,
        "kind": e.kind,
        "transient": e.transient,
        "maybe_accepted": e.maybe_accepted,
        "text": str(e),
    }


def error_cases() -> list[dict[str, Any]]:
    codes = [*sorted(DIRECTORY_CODES | TRANSIENT_CODES), "directory", "listing_withdrawn"]
    statuses = (0, 199, 200, 299, 300, 428, 429, 430, 499, 500)
    cases = []
    for i, code in enumerate(codes):
        for status in statuses:
            detail = ("", "why")[(i + status) % 2]
            cases.append(
                {"args": [code, status, detail], **_error(DirectoryError(code, status, detail))}
            )
    return cases


def _refusal_bodies(rng: random.Random) -> list[bytes]:
    """Error bodies: known and unknown codes, codes and kinds that the
    short-code rule refuses, details to clean, and bodies with no code."""
    codes: list[Any] = [*sorted(DIRECTORY_CODES)[:6], "nope", "Conflict", "conflict\n", "a" * 33]
    codes += ["rate-limited", "", " conflict", 7, None, ["conflict"]]
    kinds: list[Any] = [None, "unknown_key", "malformed", "Malformed", "unknown_key\n", "a" * 32]
    kinds += ["a" * 33, "", 3, "x-y"]
    bodies = []
    for code in codes:
        body: dict[str, Any] = {"code": code}
        if rng.random() < 0.6:
            body["detail"] = rng.choice([_detail(rng, 40), 5, None, "x" * 250])
        if rng.random() < 0.6:
            body["kind"] = rng.choice(kinds)
        bodies.append(json.dumps(body).encode())
    bodies += [json.dumps({"code": "stale_seq", "kind": k}).encode() for k in kinds]
    bodies += [b"", b"null", b"[]", b'"conflict"', b"{", b'{"detail": "x"}', b"\xff\xfe"]
    bodies += [b'{"code": "\\ud800"}', b'{"code": "conflict", "n": NaN}', b'{"code": 1e999}']
    bodies += [b'{"code": "conflict", "n": 18446744073709551616}', b"[" * 129 + b"]" * 129]
    bodies += [b'{"code": "conflict", "d": ' + b"[" * 129 + b"]" * 129 + b"}"]
    bodies += [b'{"code": "conflict", "code": "rate_limited"}', b' {"code": "conflict"} ']
    return bodies


def _answer_bodies(rng: random.Random) -> list[bytes]:
    """Success bodies: objects (with and without an owner state), and the
    texts that aren't one."""
    bodies = [b"{}", b'{"ok": true}', b'{"seq": 3, "owner_state": "verified"}']
    bodies += [json.dumps({"owner_state": rng.choice(["checking", "Revoked", 4])}).encode()]
    bodies += [b'{"a": "\\ud800"}', b'{"a": "\\ud83d\\ude00"}', b"[]", b"null", b"", b"{"]
    bodies += [b'{"n": -0}', b'{"n": 1.5e308}', b'{"n": Infinity}', b"\xc3\x28"]
    bodies += [
        b'{"d": ' + b"[" * 127 + b"]" * 127 + b"}",
        b'{"d": ' + b"[" * 128 + b"]" * 128 + b"}",
    ]
    return bodies


async def _chunks(data: bytes) -> AsyncIterator[bytes]:
    for i in range(0, len(data), 4096):
        yield data[i : i + 4096]
    if not data:
        yield b""


def _response(answer: dict[str, Any]) -> httpx.Response:
    """The answer as the network hands it over: a stream nobody has read
    (``content=`` bytes would be decoded by the mock, which the network
    path never does; the client reads raw bytes), with its length unless
    it is chunked or the case sets one."""
    body = _unb64(answer["body"]) + b" " * answer["pad"]
    headers = [(k, v) for k, v in answer["set_headers"]]
    if answer["chunked"]:
        return httpx.Response(answer["status"], headers=headers, content=_chunks(body))
    if not any(k.lower() == "content-length" for k, _ in headers):
        headers.append(("Content-Length", str(len(body))))
    return httpx.Response(answer["status"], headers=headers, stream=httpx.ByteStream(body))


def _call_case(call: str, url: str, arg: Any, answer: dict[str, Any]) -> dict[str, Any]:
    """Run one call of the real client against ``answer``: what it sent,
    the headers as it saw them, and the outcome."""
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["request"] = {
            "method": request.method,
            "url": str(request.url),
            "headers": [[k, v] for k, v in request.headers.multi_items() if k in CHOSEN_HEADERS],
            "body": _b64(request.content),
        }
        resp = _response(answer)
        seen["headers"] = [[k, v] for k, v in resp.headers.multi_items()]
        return resp

    client = DirectoryClient(
        DirectoryConfig(host="directory.example.org", keys=(), url=url),
        transport=httpx.MockTransport(handler),
    )
    case: dict[str, Any] = {"call": call, "url": url}
    try:
        if call == "fetch_listing":
            case["name"] = arg
            got = asyncio.run(client.fetch_listing(arg))
            # The bytes the call returned, by digest: some are 32 KiB.
            outcome: dict[str, Any] = {"ok": hashlib.sha256(got).hexdigest()}
        else:
            case["body"] = _b64(arg)
            sent = client.publish(arg) if call == "publish" else client.withdraw(arg)
            outcome = {"ok": asyncio.run(sent)}
    except DirectoryError as e:
        outcome = {"error": _error(e)}
    if outcome.get("error", {}).get("code") in ("unreachable", "timeout"):
        # No answer means the mock failed, not the client: never recorded.
        msg = f"the mock failed: {case} {outcome}"
        raise RuntimeError(msg)
    case["request"] = seen.get("request")
    if "headers" in seen:
        case["answer"] = {
            "status": answer["status"],
            "headers": seen["headers"],
            "body": answer["body"],
            "pad": answer["pad"],
        }
    case.update(outcome)
    return case


def _answer(  # noqa: PLR0913 - one keyword per header a case sets
    status: int,
    body: bytes,
    *,
    content_type: str | None = "application/json",
    encoding: str | None = None,
    length: str | None = None,
    pad: int = 0,
    chunked: bool = False,
    extra: tuple[tuple[str, str], ...] = (),
) -> dict[str, Any]:
    set_headers: list[tuple[str, str]] = []
    if content_type is not None:
        set_headers.append(("Content-Type", content_type))
    if encoding is not None:
        set_headers.append(("Content-Encoding", encoding))
    if length is not None:
        set_headers.append(("Content-Length", length))
    set_headers.extend(extra)
    return {
        "status": status,
        "body": _b64(body),
        "pad": pad,
        "chunked": chunked,
        "set_headers": set_headers,
    }


def _random_answer(rng: random.Random, bodies: list[bytes]) -> dict[str, Any]:
    status = rng.choice(STATUSES + STATUSES_5XX)
    length = None
    if rng.random() < 0.15:
        length = rng.choice(["abc", "-1", "+5", "1e3", "0x10", "", "99999999999999999999"])
    return _answer(
        status,
        rng.choice(bodies),
        content_type=rng.choice(CONTENT_TYPES),
        encoding=rng.choice(ENCODINGS) if rng.random() < 0.3 else None,
        length=length,
        chunked=rng.random() < 0.2,
    )


def _edge_answers(cap: int, body: bytes) -> list[dict[str, Any]]:
    """Each check of the answer at its edge: the cap on a counted body and on
    a declared length, the media type, the encoding and each status."""
    space = cap - len(body)
    answers = [
        _answer(200, body, pad=space),
        _answer(200, body, pad=space + 1),
        _answer(200, body, pad=space, chunked=True),
        _answer(200, body, pad=space + 1, chunked=True),
        _answer(201, body, pad=space + 1),
        _answer(201, body, pad=space + 1, chunked=True),
        _answer(200, body, length=str(cap)),
        _answer(200, body, length=str(cap + 1)),
        _answer(201, body, length=str(cap + 1)),
        _answer(200, body, length="00" + str(len(body))),
        _answer(200, body, extra=(("Content-Type", "application/json"),)),
        _answer(200, body, content_type="text/html", extra=(("Content-Type", "application/json"),)),
        _answer(200, body, encoding="gzip", content_type="text/plain"),
        _answer(201, body, encoding="gzip"),
        _answer(404, body, encoding="gzip"),
        _answer(200, body, encoding="identity", extra=(("Content-Encoding", "identity"),)),
    ]
    answers += [_answer(s, body) for s in STATUSES + STATUSES_5XX]
    answers += [_answer(s, body, content_type=None) for s in (200, 201, 404, 410)]
    answers += [_answer(c, b"", content_type=None) for c in (301, 302, 307, 308)]
    return answers


def call_cases(rng: random.Random) -> list[dict[str, Any]]:
    cases = []
    listing = json.dumps({"listing": "signed", "n": 1}).encode()
    answer_body = b'{"seq": 1, "owner_state": "unclaimed"}'
    refusals = _refusal_bodies(rng)
    answers = _answer_bodies(rng)
    for call in ("publish", "withdraw"):
        for i, a in enumerate(_edge_answers(MAX_ANSWER_BYTES, answer_body)):
            cases.append(_call_case(call, URLS[i % 2], listing, a))
        for body in answers:
            for status in (200, 201):
                cases.append(_call_case(call, URLS[0], listing, _answer(status, body)))
        for body in refusals:
            status = rng.choice((400, 404, 409, 410, 413, 429, 500, 503))
            cases.append(_call_case(call, URLS[0], listing, _answer(status, body)))
        for _ in range(40):
            a = _random_answer(rng, answers + refusals)
            cases.append(_call_case(call, URLS[0], rng.choice([listing, b"", b"{}"]), a))
    names = ["alice", "a", "a-b", "x" * 40, "", "Alice", "a/b", "../x", "a.json", "-a", "a_b", "é"]
    names += ["a" * 64, "a" * 65, "a--b", "a-", "1abc", "a b", "a\nb"]
    for name in names:
        cases.append(_call_case("fetch_listing", URLS[0], name, _answer(200, listing)))
    for i, a in enumerate(_edge_answers(ac.MAX_LISTING_BYTES, listing)):
        cases.append(_call_case("fetch_listing", URLS[i % 2], "alice", a))
    for body in refusals:
        status = rng.choice((400, 403, 404, 409, 410, 429, 500))
        cases.append(_call_case("fetch_listing", URLS[0], "alice", _answer(status, body)))
    for _ in range(40):
        a = _random_answer(rng, answers + refusals + [listing])
        cases.append(_call_case("fetch_listing", URLS[0], "alice", a))
    return cases


def directory_vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    return {
        "limits": {
            "max_answer_bytes": MAX_ANSWER_BYTES,
            "max_listing_bytes": ac.MAX_LISTING_BYTES,
        },
        "clean_detail": detail_cases(rng),
        "owner_state": owner_state_cases(),
        "errors": error_cases(),
        "calls": call_cases(rng),
    }


# -- the addresses an outbound request may go to -------------------------------

# Addresses of every kind is_public_address tells apart, public first.
PUBLIC = ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "2a00:1450::1"]
NOT_PUBLIC = [
    "127.0.0.1",
    "192.0.2.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",  # noqa: S104 - an address to refuse, not one bound to
    "255.255.255.255",
    "::1",
    "::",
    "fc00::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:8.8.8.8",
    "2001:db8::1",
    "64:ff9b::808:808",
]


def _resolved(rng: random.Random) -> list[str]:
    """What a name resolves to: public and other addresses mixed, repeats
    included, in a random order."""
    pool = PUBLIC + NOT_PUBLIC
    return [rng.choice(pool) for _ in range(rng.randint(0, 6))]


def address_cases(rng: random.Random) -> list[dict[str, Any]]:
    """``public_addresses`` for IP literals (never resolved), names with and
    without final dots, and names that resolve to mixes or don't resolve."""
    hosts: list[tuple[str, list[str] | None]] = [(a, None) for a in PUBLIC + NOT_PUBLIC]
    hosts += [
        (h, None) for h in ("fe80::1%eth0", "::1%2", "fe80::1%", "fe80::1%a/b", "fe80::1%a%b")
    ]
    hosts += [("1.2.3.4%x", ["8.8.8.8"]), ("[::1]", ["1.1.1.1"]), ("01.2.3.4", ["1.1.1.1"])]
    hosts += [("example.org", ["8.8.8.8"]), ("example.org.", ["127.0.0.1", "8.8.8.8"])]
    hosts += [("example.org..", ["1.1.1.1"]), ("nowhere.example", None)]
    hosts += [("only-private.example", ["10.0.0.1", "::1"]), ("none.example", [])]
    hosts += [(f"host{i}.example", _resolved(rng)) for i in range(40)]
    cases = []
    for host, answer in hosts:
        lookups: list[list[Any]] = []

        async def resolver(name: str, port: int, answer: list[str] | None = answer) -> list[str]:
            lookups.append([name, port])  # noqa: B023 - each case's own list, used at once
            if answer is None:
                msg = "no such name"
                raise OSError(msg)
            return answer

        port = rng.choice([443, 8443])
        case: dict[str, Any] = {"host": host, "port": port, "resolves_to": answer}
        try:
            case["public"] = asyncio.run(public_addresses(host, port, resolver))
        except OSError:
            case["error"] = True
        case["lookups"] = lookups
        cases.append(case)
    return cases


class _Pinned:
    """The resolver and the pinned dial, recorded: what was looked up, which
    address was dialled, the request sent, and the answer as the client saw
    it."""

    def __init__(self, names: dict[str, list[str]], answer: dict[str, Any] | None) -> None:
        self.names, self.answer = names, answer
        self.seen: dict[str, Any] = {"lookups": [], "dialled": None, "request": None}

    async def resolver(self, name: str, port: int) -> list[str]:
        self.seen["lookups"].append([name, port])
        found = self.names.get(name)
        if found is None:
            msg = "no such name"
            raise OSError(msg)
        return found

    def transport_for(self, address: str) -> httpx.AsyncBaseTransport:
        self.seen["dialled"] = address

        def handler(request: httpx.Request) -> httpx.Response:
            if self.answer is None:
                msg = "connection refused"
                raise httpx.ConnectError(msg)
            self.seen["request"] = {
                "method": request.method,
                "url": str(request.url),
                "headers": [
                    [k, v] for k, v in request.headers.multi_items() if k in CHOSEN_HEADERS
                ],
            }
            resp = _response(self.answer)
            self.seen["headers"] = [[k, v] for k, v in resp.headers.multi_items()]
            return resp

        return httpx.MockTransport(handler)

    def record(self, case: dict[str, Any]) -> dict[str, Any]:
        case.update({k: self.seen[k] for k in ("lookups", "dialled", "request")})
        if self.answer is not None and "headers" in self.seen:
            case["answer"] = {
                "status": self.answer["status"],
                "headers": self.seen["headers"],
                "body": self.answer["body"],
                "pad": self.answer["pad"],
            }
        return case


def _fetch_case(domain: str, names: dict[str, list[str]], answer: Any) -> dict[str, Any]:
    pinned = _Pinned(names, answer)
    fetcher = OwnerFileFetcher(resolver=pinned.resolver, transport_for=pinned.transport_for)
    got = asyncio.run(fetcher.fetch(domain))
    case: dict[str, Any] = {"domain": domain, "names": names}
    case["data"] = None if got.data is None else hashlib.sha256(got.data).hexdigest()
    case["failure"] = got.failure
    return pinned.record(case)


def fetch_cases(rng: random.Random) -> list[dict[str, Any]]:
    """``OwnerFileFetcher.fetch``: domains that aren't one, names that
    resolve to nothing public or nowhere, a refused connection, and every
    check of the answer at its edge."""
    owner = json.dumps({"version": 1, "identities": []}).encode()
    good = {"example.org.": ["10.0.0.1", "8.8.8.8", "1.1.1.1"]}
    cases = [
        _fetch_case(d, good, _answer(200, owner))
        for d in ("", "-bad.example", "a..b", "Example.org", "x" * 300, "1.2.3.4", "localhost")
    ]
    cases.append(_fetch_case("example.org", {"example.org.": ["127.0.0.1", "::1"]}, None))
    cases.append(_fetch_case("example.org", {}, None))
    cases.append(_fetch_case("example.org", good, None))
    cases += [
        _fetch_case("example.org", good, a) for a in _edge_answers(ac.MAX_OWNER_FILE_BYTES, owner)
    ]
    cases += [
        _fetch_case("example.org", good, _random_answer(rng, [owner, b"{}", b"[]", b""]))
        for _ in range(30)
    ]
    return cases


def _dial_case(call: str, names: dict[str, list[str]], answer: Any) -> dict[str, Any]:
    pinned = _Pinned(names, answer)
    client = DirectoryClient(
        DirectoryConfig(host="directory.example.org", keys=(), url="https://directory.example.org"),
        resolver=pinned.resolver,
        transport_for=pinned.transport_for,
    )
    listing = b'{"listing": 1}'
    case: dict[str, Any] = {"call": call, "names": names}
    try:
        if call == "fetch_listing":
            case["ok"] = hashlib.sha256(asyncio.run(client.fetch_listing("alice"))).hexdigest()
        else:
            sent = client.publish(listing) if call == "publish" else client.withdraw(listing)
            case["ok"] = asyncio.run(sent)
    except DirectoryError as e:
        case["error"] = _error(e)
    return pinned.record(case)


def dial_cases() -> list[dict[str, Any]]:
    """``DirectoryClient`` over an ``https`` directory: the name resolved
    once, the first public address dialled; nothing public is ``blocked``,
    a name that doesn't resolve or a refused connection ``unreachable``."""
    host = "directory.example.org."
    mixes: list[dict[str, list[str]]] = [
        {host: ["10.0.0.1", "2a00:1450::1", "8.8.8.8"]},
        {host: ["8.8.8.8", "8.8.8.8"]},
        {host: ["127.0.0.1", "169.254.169.254"]},
        {host: []},
        {},
    ]
    cases = []
    for call in ("publish", "withdraw", "fetch_listing"):
        for names in mixes:
            cases.append(_dial_case(call, names, _answer(200, b'{"seq": 1}')))
        cases.append(_dial_case(call, mixes[0], None))
    return cases


DIRECTORY_URLS = [
    "https://directory.example.org",
    "https://directory.example.org/",
    "https://directory.example.org:8443",
    "HTTPS://Directory.Example.org",
    "https://directory.example.org/v0",
    "https://directory.example.org//",
    "https://directory.example.org?",
    "https://directory.example.org?x=1",
    "https://directory.example.org#",
    "https://directory.example.org#top",
    "https://user@directory.example.org",
    "https://user:pw@directory.example.org",
    "https://:443",
    "https:///v0",
    "https:directory.example.org",
    "https://directory.example.org:abc",
    "https://localhost",
    "https://api.localhost",
    "https://127.0.0.1",
    "https://10.0.0.1",
    "https://[::1]",
    "https://[fe80::1%25eth0]",
    "https://[2a00:1450::1%]",
    "https://[2a00:1450::1%a%b]",
    "https://[1.2.3.4]",
    "https://8.8.8.8",
    "https://[2a00:1450::1]:8443",
    "https://[example.org]",
    "https://[::1",
    "https://::1]",
    "https://directory.example.org]",
    "https://a[::1]",
    "https://a[2a00:1450::1]",
    "https://[2a00:1450::1%25eth0]",
    "https://[2a00:1450::1]x",
    "http://localhost:8471",
    "http://LOCALHOST:8471/",
    "http://api.localhost:8471",
    "http://127.0.0.1:8471",
    "http://127.1.2.3",
    "http://[::1]:8471",
    "http://[::ffff:127.0.0.1]",
    "http://10.0.0.1:8080",
    "http://private.example",
    "http://8.8.8.8",
    "http://user@localhost",
    "ftp://directory.example.org",
    "directory.example.org",
    " https://directory.example.org",
    "https://directory.example.org ",
    "https://directory.example.org\t",
    "https://dir\x7fectory.example.org",
    "",
]


def directory_url_cases() -> list[dict[str, Any]]:
    """``agentconnect.config._directory_url``: a directory's base URL as the
    config takes it (normalised) or refuses it."""
    cases = []
    for url in DIRECTORY_URLS:
        try:
            cases.append({"url": url, "ok": _directory_url(url, "directory.example.org")})
        except ConfigError:
            cases.append({"url": url, "ok": None})
        except ac.AgentConnectError as e:
            # Refused too, but not as a ConfigError: the core's address check
            # raises for a zoned IPv6 host, which the config doesn't catch.
            cases.append({"url": url, "ok": None, "python_raises": type(e).__name__})
    return cases


def ownerfile_vectors() -> dict[str, Any]:
    rng = random.Random(SEED + 2)  # noqa: S311 - test vectors, not secrets
    return {
        "limits": {
            "fetch_timeout_secs": FETCH_TIMEOUT_SECS,
            "request_timeout_secs": REQUEST_TIMEOUT_SECS,
            "https_port": HTTPS_PORT,
            "max_owner_file_bytes": ac.MAX_OWNER_FILE_BYTES,
        },
        "public_addresses": address_cases(rng),
        "fetch": fetch_cases(rng),
        "directory": dial_cases(),
        "directory_urls": directory_url_cases(),
    }


# -- the store's listings and doors --------------------------------------------

LISTING_TABLES = {"listings": "directory, name", "doors": "door_id"}
HOSTS = ("directory.example.org", "other.example.org")
NAMES = ("alice", "bob", "carol")
LISTING_STATES = ("publishing", "published", "refused", "withdrawing", "withdrawn", "failing")
DOOR_STATES = ("registering", "registered", "current", "retiring", "closing")
# Each listing column but the key, and how a random value of it is made.
_TEXT, _OPT_TEXT, _INT, _OPT_INT, _OPT_BLOB = "text", "opt_text", "int", "opt_int", "opt_blob"
LISTING_KINDS = {
    "state": _TEXT,
    "content": _TEXT,
    "token": _TEXT,
    "token_expires_at": _INT,
    "owner_domain": _OPT_TEXT,
    "seq": _INT,
    "max_signed_seq": _INT,
    "published": _OPT_BLOB,
    "published_sha256": _OPT_TEXT,
    "published_at": _OPT_INT,
    "pending": _OPT_BLOB,
    "pending_door": _OPT_TEXT,
    "owner_state": _OPT_TEXT,
    "next_renewal_at": _OPT_INT,
    "retry_at": _OPT_INT,
    "attempts": _INT,
    "failing_since": _OPT_INT,
    "stale_since": _OPT_INT,
    "last_error": _OPT_TEXT,
    "token_warned": _INT,
    "restore_state": _OPT_TEXT,
    "restore_renewal_at": _OPT_INT,
    "created_at": _INT,
    "updated_at": _INT,
}
DOOR_KINDS = {"directory": _TEXT, "name": _TEXT, "expires_at": _INT, "created_at": _INT}


def _cell(value: Any) -> Any:
    """A stored value as JSON: a BLOB as ``{"blob": <b64>}``."""
    if isinstance(value, bytes):
        return {"blob": _b64(value)}
    return value


def _cells(row: dict[str, Any] | None) -> dict[str, Any] | None:
    return None if row is None else {k: _cell(v) for k, v in row.items()}


def _listing_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        t: [[_cell(v) for v in row] for row in db.execute(f"SELECT * FROM {t} ORDER BY {order}")]  # noqa: S608
        for t, order in LISTING_TABLES.items()
    }


def _value_of(rng: random.Random, column: str, kind: str, now: int) -> Any:  # noqa: PLR0911 - one per column kind
    if kind in (_OPT_TEXT, _OPT_INT, _OPT_BLOB) and rng.random() < 0.3:
        return None
    if column == "state":
        return rng.choice(LISTING_STATES)
    if column in ("owner_state", "restore_state"):
        return rng.choice([*sorted(OWNER_STATES), *LISTING_STATES])
    if column == "content":
        return json.dumps({"name": rng.choice(NAMES), "about": _detail(rng)})
    if kind in (_TEXT, _OPT_TEXT):
        # Words, not random bytes: a token-like string trips the secret scan.
        return f"{column}-{rng.randint(0, 99)}"
    if kind == _OPT_BLOB:
        return rng.randbytes(rng.randint(0, 40))
    if column == "token_warned":
        return rng.choice([0, 1])
    if column in ("seq", "max_signed_seq", "attempts"):
        return rng.randint(0, 9)
    # A time, a few minutes either side of now, ties included.
    return now + rng.randint(-3, 3) * 60


def _listing_row(rng: random.Random, now: int) -> dict[str, Any]:
    row: dict[str, Any] = {"directory": rng.choice(HOSTS), "name": rng.choice(NAMES)}
    row.update({c: _value_of(rng, c, k, now) for c, k in LISTING_KINDS.items()})
    return row


def _known_door(rng: random.Random, store: Any) -> str:
    doors = [d["door_id"] for d in store.doors()]
    if doors and rng.random() < 0.8:
        return str(rng.choice(doors))
    return _b64(rng.randbytes(16))


def _listing_op(  # noqa: PLR0912, PLR0915 - one branch per store call
    rng: random.Random, store: Any, now: int
) -> dict[str, Any]:
    """One store call on the listings and doors, with random arguments, and
    what it answered (or the name of the error it raised)."""
    op = rng.choice(
        ["put_listing"] * 3
        + ["update_listing"] * 4
        + ["listing", "listings", "doors", "door_secrets", "delete_door", "drop_door_secret"]
        + ["add_door"] * 3
        + ["update_door"] * 2
    )
    host, name = rng.choice(HOSTS), rng.choice(NAMES)
    args: dict[str, Any]
    call: Any
    if op == "put_listing":
        row = _listing_row(rng, now)
        args, call = {"row": _cells(row)}, lambda: store.put_listing(row)
    elif op == "update_listing":
        columns = rng.sample(sorted(LISTING_KINDS), rng.randint(1, 4))
        if rng.random() < 0.08:
            columns.append(rng.choice(["directory", "name", "nope", "secret"]))
        fields = {c: _value_of(rng, c, LISTING_KINDS.get(c, _TEXT), now) for c in columns}
        args = {"directory": host, "name": name, "fields": _cells(fields)}
        call = lambda: store.update_listing(host, name, **fields)  # noqa: E731
    elif op == "listing":
        args, call = {"directory": host, "name": name}, lambda: _cells(store.listing(host, name))
    elif op == "listings":
        args, call = {}, lambda: [_cells(r) for r in store.listings()]
    elif op == "add_door":
        door_id = _known_door(rng, store) if rng.random() < 0.1 else _b64(rng.randbytes(16))
        # One seeded byte, repeated: the store keeps any bytes, and a random
        # key-like value trips the secret scan.
        secret = bytes([rng.randrange(256)]) * 32
        args = {
            "door_id": door_id,
            "directory": host,
            "name": name,
            "secret": _b64(secret),
            "expires_at": now + rng.randint(0, 3) * 60,
            "now": now,
        }
        call = lambda: store.add_door(  # noqa: E731
            door_id=door_id,
            directory=host,
            name=name,
            secret=secret,
            expires_at=args["expires_at"],
            now=now,
        )
    elif op == "doors":
        d = rng.choice([None, host])
        n = rng.choice([None, name])
        args, call = {"directory": d, "name": n}, lambda: [_cells(r) for r in store.doors(d, n)]
    elif op == "door_secrets":
        args, call = {}, lambda: [[i, _b64(s)] for i, s in store.door_secrets()]
    elif op == "drop_door_secret":
        door_id, state = _known_door(rng, store), rng.choice(DOOR_STATES)
        args = {"door_id": door_id, "state": state}
        call = lambda: store.drop_door_secret(door_id, state)  # noqa: E731
    elif op == "update_door":
        door_id = _known_door(rng, store)
        columns = [*rng.sample(sorted(DOOR_KINDS), rng.randint(0, 2)), "state"]
        if rng.random() < 0.1:
            columns.append(rng.choice(["door_id", "secret", "nope"]))
        fields = {
            c: rng.choice(DOOR_STATES)
            if c == "state"
            else _value_of(rng, c, DOOR_KINDS.get(c, _TEXT), now)
            for c in columns
        }
        if "directory" in fields:
            fields["directory"] = rng.choice(HOSTS)
        if "name" in fields:
            fields["name"] = rng.choice(NAMES)
        args = {"door_id": door_id, "fields": _cells(fields)}
        call = lambda: store.update_door(door_id, **fields)  # noqa: E731
    else:
        door_id = _known_door(rng, store)
        args, call = {"door_id": door_id}, lambda: store.delete_door(door_id)
    try:
        return {"op": op, "args": args, "result": call()}
    except Exception as e:
        return {"op": op, "args": args, "error": type(e).__name__}


def listings_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s listing and door calls on a copy of the
    data-directory fixture, for ``testdata/runtime-listings.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            for i in range(400):
                step = _listing_op(rng, store, START + i * 30)
                if i % 25 == 24:
                    step["tables"] = _listing_tables(store)
                steps.append(step)
            steps.append(
                {"op": "end", "args": {}, "result": None, "tables": _listing_tables(store)}
            )
        finally:
            store.close()
    return {"steps": steps}


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                _compact(case) + ("," if j < len(value) - 1 else "") for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            lines.append(f"{json.dumps(key)}: {_compact(value)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _compact(value: Any) -> str:
    # ASCII only: a detail holds lone surrogates and unassigned characters
    # that an editor or a hook would change.
    return json.dumps(value, separators=(",", ":"))


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {
        DIRECTORY_OUT: render(directory_vectors()),
        OWNERFILE_OUT: render(ownerfile_vectors()),
        LISTINGS_OUT: render(listings_vectors()),
    }


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_discovery_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
