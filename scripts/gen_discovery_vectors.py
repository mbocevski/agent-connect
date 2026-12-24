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
* ``testdata/runtime-knock-requests.json``: the store's knock request calls
  (``agentconnect.store``), call by call on a copy of the data-directory
  fixture (``runtime/tests/knock_requests_vectors.rs``).
* ``testdata/runtime-knock-owner.json``: the door owner's half of
  ``KnockService`` (a knock received, dropped, held or decided by a rule;
  the human's rejection and the decisions after), its surroundings scripted
  (``runtime/tests/knock_owner_vectors.rs``).
* ``testdata/runtime-knock-approve.json``: the door owner's approval of a
  knock (``KnockService``: the approvals the human sees, the human's and a
  rule's approval, what lapses, and an approval that fails), its
  surroundings scripted (``runtime/tests/knock_approve_vectors.rs``).
* ``testdata/runtime-knock-add.json``: an approved knock's Add and its
  Welcome (``KnockService``: ``build_add``, ``after_add`` and
  ``_refused_after_add``), its surroundings scripted
  (``runtime/tests/knock_add_vectors.rs``).
* ``testdata/runtime-knock-send.json``: the knocker's knocks
  (``KnockService``: ``knock``, the owner-domain claim, ``send_frame`` and
  ``_end``), its surroundings scripted
  (``runtime/tests/knock_send_vectors.rs``).
* ``testdata/runtime-knock-welcome.json``: a knock's Welcome
  (``KnockService``: ``on_welcome``, ``_join_failed`` and
  ``finish_welcome``), its surroundings scripted
  (``runtime/tests/knock_welcome_vectors.rs``).
* ``testdata/runtime-knock-pass.json``: the knock timer's pass on the door
  owner's side (``KnockService``: ``_settle``, ``_owner_domain_pass``,
  ``_purge``, ``_next_due`` and ``step``), its surroundings scripted
  (``runtime/tests/knock_pass_vectors.rs``).
* ``testdata/runtime-drafts.json``: the owner's listing drafts
  (``agentconnect.runtime.listing``): ``_draft`` and ``preview`` through a
  stand-in engine and store, ``trust.says_human_approves``, and the API's
  error statuses (``runtime/tests/drafts_vectors.rs``).
* ``testdata/runtime-owner-domain-schedule.json``: which owner domains are
  fetched, and when (``OwnerDomainChecks.allowed``, ``due``, ``next_due``,
  ``fetch_due``), around a stand-in store
  (``runtime/tests/owner_domain_schedule_vectors.rs``).
* ``testdata/runtime-knock-lookups.json``: the knocker's lookups
  (``KnockService``: a listing reference, ``inspect``, ``search``) with the
  directory and the owner fetch scripted (``runtime/tests/knock_lookups_vectors.rs``).
* ``testdata/runtime-owner-domains.json``: the door owner's owner-domain
  checks (``agentconnect.runtime.owner_domains``) and the store's
  owner-domain tables, call by call on a copy of the data-directory fixture
  (``runtime/tests/owner_domains_vectors.rs``).
* ``testdata/runtime-listing-plans.json``: what each step of the listing
  manager writes and raises (``runtime/tests/listing_plans_vectors.rs``).
* ``testdata/runtime-listing-rounds.json``: one round of the listing
  manager with the relay and the directory scripted, and
  ``testdata/runtime-listing-worker.json``: its withdrawal and its worker's
  passes, and ``testdata/runtime-listing-publish.json``: the human's publish
  (``runtime/tests/listing_rounds_vectors.rs``).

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
import collections
import contextlib
import dataclasses
import hashlib
import json
import random
import shutil
import sys
import tempfile
import types
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import httpx

import agentconnect_core as ac
from agentconnect.config import Config, ConfigError, DirectoryConfig, _directory_url
from agentconnect.directory_client import (
    DIRECTORY_CODES,
    MAX_ANSWER_BYTES,
    MAX_SEARCH_BYTES,
    OWNER_STATES,
    REQUEST_TIMEOUT_SECS,
    TRANSIENT_CODES,
    DirectoryClient,
    DirectoryError,
    clean_detail,
    owner_state,
)
from agentconnect.failpoints import FailpointError
from agentconnect.ownerfile import (
    FETCH_TIMEOUT_SECS,
    HTTPS_PORT,
    OwnerFetch,
    OwnerFileFetcher,
    public_addresses,
)
from agentconnect.relay import RelayError
from agentconnect.runtime.engine import Engine, canonical
from agentconnect.runtime.errors import ERROR_STATUS, ApiError
from agentconnect.runtime.listing import (
    EXPIRY_SLACK_SECS,
    HOLDING,
    MIN_TOKEN_LEFT_SECS,
    NOT_REGISTERED,
    PENDING_DOOR,
    REFUSAL_STATUS,
    STOP_RENEWING,
    ListingManager,
)
from agentconnect.runtime.owner_domains import (
    CHECK_TTL_SECS,
    FAILURE_GRACE_SECS,
    FAILURE_NOTICE_SECS,
    MAX_FETCHES,
    RECHECK_SECS,
    OwnerDomainChecks,
)
from agentconnect.runtime.trust import says_human_approves

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable

    from agentconnect.runtime.engine import Engine

ROOT = Path(__file__).resolve().parents[1]
DIRECTORY_OUT = ROOT / "testdata" / "runtime-directory.json"
OWNERFILE_OUT = ROOT / "testdata" / "runtime-ownerfile.json"
LISTINGS_OUT = ROOT / "testdata" / "runtime-listings.json"
KNOCK_REQUESTS_OUT = ROOT / "testdata" / "runtime-knock-requests.json"
KNOCK_OWNER_OUT = ROOT / "testdata" / "runtime-knock-owner.json"
KNOCK_APPROVE_OUT = ROOT / "testdata" / "runtime-knock-approve.json"
KNOCK_ADD_OUT = ROOT / "testdata" / "runtime-knock-add.json"
KNOCK_PASS_OUT = ROOT / "testdata" / "runtime-knock-pass.json"
KNOCK_SEND_OUT = ROOT / "testdata" / "runtime-knock-send.json"
KNOCK_WELCOME_OUT = ROOT / "testdata" / "runtime-knock-welcome.json"
DRAFTS_OUT = ROOT / "testdata" / "runtime-drafts.json"
OWNER_DOMAINS_OUT = ROOT / "testdata" / "runtime-owner-domains.json"
SCHEDULE_OUT = ROOT / "testdata" / "runtime-owner-domain-schedule.json"
KNOCKS_OUT = ROOT / "testdata" / "runtime-knock-lookups.json"
PLANS_OUT = ROOT / "testdata" / "runtime-listing-plans.json"
ROUNDS_OUT = ROOT / "testdata" / "runtime-listing-rounds.json"
WORKER_OUT = ROOT / "testdata" / "runtime-listing-worker.json"
PUBLISH_OUT = ROOT / "testdata" / "runtime-listing-publish.json"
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
        if call == "search":
            case["q"], case["skill"] = arg
            outcome: dict[str, Any] = {"ok": asyncio.run(client.search(*arg))}
        elif call == "fetch_listing":
            case["name"] = arg
            got = asyncio.run(client.fetch_listing(arg))
            # The bytes the call returned, by digest: some are 32 KiB.
            outcome = {"ok": hashlib.sha256(got).hexdigest()}
        else:
            case["body"] = _b64(arg)
            sent = client.publish(arg) if call == "publish" else client.withdraw(arg)
            outcome = {"ok": asyncio.run(sent)}
    except DirectoryError as e:
        outcome = {"error": _error(e)}
    failed = outcome.get("error")
    if isinstance(failed, dict) and failed.get("code") in ("unreachable", "timeout"):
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


def call_cases(rng: random.Random) -> list[dict[str, Any]]:  # noqa: PLR0912 - one block per call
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
    # A search: its query string as urlencode writes it, and its answer.
    found = canonical({"results": [{"name": "alice"}], "truncated": False})
    queries = [
        (None, None), ("", ""), ("plan", None), (None, "sql"), ("release plans", "ci/cd"),
        ("a&b=c", "x+y"), ("é ü", "~_.-"), ("%41", "q?#"),
    ]  # fmt: skip
    for q in queries:
        cases.append(_call_case("search", URLS[0], q, _answer(200, found)))
    cases.append(_call_case("search", URLS[0], ("plan", None), _answer(200, b"[1]")))
    for i, a in enumerate(_edge_answers(MAX_SEARCH_BYTES, found)):
        cases.append(_call_case("search", URLS[i % 2], ("plan", None), a))
    for body in refusals:
        status = rng.choice((400, 404, 429, 500, 503))
        cases.append(_call_case("search", URLS[0], ("plan", None), _answer(status, body)))
    for _ in range(30):
        a = _random_answer(rng, answers + refusals + [found])
        cases.append(_call_case("search", URLS[0], ("plan", None), a))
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
        elif call == "search":
            case["ok"] = asyncio.run(client.search("plan", None))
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
    for call in ("publish", "withdraw", "fetch_listing", "search"):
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
    "https://[2a00:1450::1]]",
    "https://[[2a00:1450::1]",
    "https://user@[2a00:1450::1]",
    "https://[2a00:1450::1]@directory.example.org",
    "https://[2a00:1450::1]:",
    "https://user%3Apw%40directory.example.org",
    "https://user:pw%40directory.example.org:8443",
    "http://user%3Apw%40localhost:8471",
    "http://[::1%25lo]:8471",
    "http://[fe80::1%25lo]:8471",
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


# -- the door owner's knock requests --------------------------------------------

KNOCK_STATUSES = ("pending", "auto", "approving", "checking", "approved", "rejected", "failed")
KNOCK_IDS = tuple(f"kn-{i:02d}" for i in range(8))
KNOCK_DOORS = ("door-a", "door-b")
KNOCK_GROUPS = ("g-1", "g-2", "g-3")
KNOCK_IDENTITIES = ("ac:v0:alice", "ac:v0:bob", "ac:v0:carol")


def _knock_request_row(rng: random.Random, request_id: str, now: int) -> dict[str, Any]:
    """A knock request as the knock service records one, with random
    values: the optional columns now and then left out, as a dict may."""
    row: dict[str, Any] = {
        "request_id": request_id,
        "knock_id": f"k-{request_id}-{rng.randrange(3)}",
        "door_id": rng.choice(KNOCK_DOORS),
        "directory": rng.choice(HOSTS),
        "name": rng.choice(NAMES),
        "identity": rng.choice(KNOCK_IDENTITIES),
        "mailbox_id": f"mb-{rng.randrange(4)}",
        "kp_ref": f"kp-{rng.randrange(100)}",
        "ts": now - rng.randrange(60),
        "lapses_at": now + rng.randrange(3600),
        "received_at": now - rng.randrange(3),
        "status": rng.choice(KNOCK_STATUSES[:4]),
    }
    optional = {
        "display_name": lambda: rng.choice(["Alice", "Bob", "é"]),
        "note": lambda: rng.choice(["hello", ""]),
        "group_id": lambda: rng.choice(KNOCK_GROUPS),
        "purpose": lambda: rng.choice(["plan", "review"]),
        "decided_at": lambda: now - rng.randrange(100),
        "rule": lambda: rng.choice(["r1", "r2"]),
        "anchor": lambda: rng.choice(["introduction", "owner_domain"]),
        "rule_hash": lambda: rng.choice(["h1", "withdrawn:rule_removed"]),
        "owner_domain": lambda: "example.com",
        "owner_check": lambda: rng.choice(["vouches", "failed"]),
        "intro_id": lambda: f"in-{rng.randrange(5)}",
    }
    for column, value in optional.items():
        if rng.random() < 0.3:
            row[column] = value()
    return row


def _knock_request_op(  # noqa: PLR0912, PLR0915 - one branch per store call
    rng: random.Random, store: Any, now: int
) -> dict[str, Any]:
    """One store call on the knock requests, with random arguments, and what
    it answered (or the name of the error it raised)."""
    op = rng.choice(
        ["add_knock_request"] * 4
        + ["decide_knock_request"] * 3
        + ["knock_request", "knock_requests", "knock_request_secret", "knock_request_for_group"]
        + ["open_knock_counts", "settle_checked_knock", "set_knock_intro", "knock_to_human"]
        + ["purge_knock_requests", "withdraw_knock_approval", "knock_withdrawn"]
    )
    request_id = rng.choice(KNOCK_IDS)
    # A call that acts on one state picks, mostly, a request in it: both of
    # its answers come up.
    wanted = {"settle_checked_knock": "checking", "knock_to_human": "auto"}.get(op)
    if wanted is not None and rng.random() < 0.7:
        found = [r["request_id"] for r in store.knock_requests(wanted)]
        if found:
            request_id = rng.choice(found)
    args: dict[str, Any]
    call: Any
    if op == "add_knock_request":
        row = _knock_request_row(rng, request_id, now)
        # One seeded byte, repeated: the store keeps any bytes, and a random
        # key-like value trips the secret scan.
        knock = bytes([rng.randrange(256)]) * 24
        args = {"row": _cells(row), "knock": _b64(knock)}
        call = lambda: store.add_knock_request(row, knock)  # noqa: E731
    elif op == "knock_request":
        args, call = {"request_id": request_id}, lambda: _cells(store.knock_request(request_id))
    elif op == "knock_requests":
        statuses = rng.sample(KNOCK_STATUSES, rng.choice([0, 0, 1, 2, 3]))
        args = {"statuses": statuses}
        call = lambda: [_cells(r) for r in store.knock_requests(*statuses)]  # noqa: E731
    elif op == "knock_request_secret":
        args = {"request_id": request_id}
        call = lambda: _cell(store.knock_request_secret(request_id))  # noqa: E731
    elif op == "knock_request_for_group":
        group_id = rng.choice(KNOCK_GROUPS)
        args = {"group_id": group_id}
        call = lambda: _cells(store.knock_request_for_group(group_id))  # noqa: E731
    elif op == "open_knock_counts":
        door, host, name = rng.choice(KNOCK_DOORS), rng.choice(HOSTS), rng.choice(NAMES)
        identity = rng.choice(KNOCK_IDENTITIES)
        args = {"door_id": door, "directory": host, "name": name, "identity": identity}
        call = lambda: list(store.open_knock_counts(door, host, name, identity))  # noqa: E731
    elif op == "decide_knock_request":
        status = rng.choice(KNOCK_STATUSES[1:])
        expect = rng.choice([None, ["pending"], ["pending", "auto", "approving"], ["checking"]])
        keep_secret, keep_name = rng.random() < 0.3, rng.random() < 0.3
        group_id = rng.choice([None, *KNOCK_GROUPS])
        purpose = rng.choice([None, "plan"])
        args = {
            "request_id": request_id,
            "status": status,
            "now": now,
            "expect": expect,
            "keep_secret": keep_secret,
            "keep_name": keep_name,
            "group_id": group_id,
            "purpose": purpose,
        }
        kwargs: dict[str, Any] = {
            "keep_secret": keep_secret,
            "keep_name": keep_name,
            "group_id": group_id,
            "purpose": purpose,
        }
        if expect is not None:
            kwargs["expect"] = tuple(expect)
        call = lambda: store.decide_knock_request(request_id, status, now, **kwargs)  # noqa: E731
    elif op == "settle_checked_knock":
        status = rng.choice(["pending", "auto"])
        check = rng.choice(["vouches", "failed", "revoked"])
        rule, anchor = rng.choice([(None, None), ("r1", "owner_domain")])
        rule_hash = rng.choice([None, "h1"])
        args = {
            "request_id": request_id,
            "status": status,
            "owner_check": check,
            "rule": rule,
            "anchor": anchor,
            "rule_hash": rule_hash,
        }
        call = lambda: store.settle_checked_knock(  # noqa: E731
            request_id, status, check, rule=rule, anchor=anchor, rule_hash=rule_hash
        )
    elif op == "set_knock_intro":
        intro_id = f"in-{rng.randrange(5)}"
        args = {"request_id": request_id, "intro_id": intro_id}
        call = lambda: store.set_knock_intro(request_id, intro_id)  # noqa: E731
    elif op == "knock_to_human":
        args, call = {"request_id": request_id}, lambda: store.knock_to_human(request_id)
    elif op == "purge_knock_requests":
        before = now - rng.choice([0, 30, 300, 3000])
        args, call = {"before": before}, lambda: store.purge_knock_requests(before)
    elif op == "withdraw_knock_approval":
        reason = rng.choice(["rule_removed", "rule_disabled"])
        args = {"request_id": request_id, "reason": reason}
        call = lambda: store.withdraw_knock_approval(request_id, reason)  # noqa: E731
    else:
        args = {"request_id": request_id}

        def call() -> Any:
            row = store.knock_request(request_id)
            return (
                None
                if row is None
                else [store.knock_withdrawn(row) is not None, store.knock_withdrawn(row)]
            )

    try:
        return {"op": op, "args": args, "result": call()}
    except Exception as e:
        return {"op": op, "args": args, "error": type(e).__name__}


def _knock_request_table(store: Any) -> list[list[Any]]:
    db = store._db  # the vectors read the rows as stored
    return [
        [_cell(v) for v in row]
        for row in db.execute("SELECT * FROM knock_requests ORDER BY request_id")
    ]


def knock_requests_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s knock request calls on a copy of the
    data-directory fixture, for ``testdata/runtime-knock-requests.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 14)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            for i in range(500):
                step = _knock_request_op(rng, store, START + i * 30)
                if i % 25 == 24:
                    step["table"] = _knock_request_table(store)
                steps.append(step)
            steps.append(
                {"op": "end", "args": {}, "result": None, "table": _knock_request_table(store)}
            )
        finally:
            store.close()
    return {"steps": steps}


# -- the door owner: receiving a knock and deciding it --------------------------

OWNER_WHO = ("me", "alice", "bob", "carol", "dave", "erin", "frank", "grace")
OWNER_SEEDS = {who: SEED + 30 + i for i, who in enumerate(OWNER_WHO)}
OWNER_NOW = START + 40 * 86_400
OWNER_DOMAIN = "example.com"
OWNER_LIMITS = {"failures": 2, "opened": 3, "max_pending": 4, "ledger": 16}


def _door_id(n: int) -> str:
    return _b64(bytes([n]) * 16)


OWNER_DOORS = {
    "a": (_door_id(1), "directory.example.org", "alice"),
    "b": (_door_id(2), "directory.example.org", "bob"),
    "c": (_door_id(3), "directory.example.org", "carol"),
}


class _Kinded(Exception):  # noqa: N818 - raised as the core raises a kinded error
    pass


def _core_error(kind: str) -> Exception:
    """An error the core binding raises: an ``AgentConnectError`` with its
    ``kind`` set, as ``with_kind`` sets it."""
    e = ac.AgentConnectError(f"scripted {kind}")
    e.kind = kind  # the binding sets it too
    return e


class _Verified:
    """A knock that passed the core's checks, as the owner reads it: its
    fields from the case, and remembered in the ledger as the core does
    (``seen``, then ``insert``)."""

    def __init__(self, fields: dict[str, Any]) -> None:
        self.f = fields
        self.identity = fields["identity"]
        self.knock_id = bytes([fields["n"] % 256]) * 15 + bytes([fields["n"] // 256])
        self.key_package_ref = bytes([100 + fields["kp"] % 100]) * 32
        self.forget_after = fields["forget_after"]
        self.mailbox_id = fields["mailbox_id"]
        self.display_name = fields["display_name"]
        self.note = fields.get("note")
        self.ts = fields["ts"]
        self.lapses_at = fields["lapses_at"]
        self.owner_domain = fields.get("owner_domain")
        self.fingerprint = fields["fingerprint"]

    def remember_in(self, ledger: Any) -> None:
        if ledger.seen(self.knock_id, self.key_package_ref):
            raise _core_error("replay")
        ledger.insert(self.knock_id, self.key_package_ref, self.forget_after)

    def to_secret_bytes(self) -> bytes:
        # One seeded byte, repeated: a random key-like value trips the
        # secret scan.
        return bytes([self.f["n"] % 256]) * 40


class _OwnerStore:
    """The real store, but for the two writes the runtime's host makes
    (``add_rule_use``, ``add_open_identity``): those are recorded."""

    def __init__(self, store: Any, log: list[Any]) -> None:
        self._real, self._log = store, log

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def add_rule_use(self, rule: str, now: int) -> None:
        self._log.append(["add_rule_use", rule, now])

    def add_open_identity(self, rule: str, identity: str, now: int) -> None:
        self._log.append(["add_open_identity", rule, identity, now])


def _request_json(r: Any) -> dict[str, Any]:
    out = dataclasses.asdict(r)
    out["introductions"] = [dataclasses.asdict(i) for i in r.introductions]
    return out


def _introduced(d: dict[str, Any]) -> Any:
    from agentconnect.runtime.trust import Introduced  # noqa: PLC0415

    return Introduced(**d)


class _OwnerWorld:
    """One owner runtime over a copy of the data-directory fixture, its
    surroundings scripted per step and every call to them logged."""

    def __init__(self, store: Any) -> None:  # noqa: PLR0915 - one stand-in per call
        from agentconnect.runtime.owner_domains import OwnerDomainChecks  # noqa: PLC0415

        knocks = knocks_module()
        self.ids = {k: ac.Identity._generate_for_testing(v).id for k, v in OWNER_SEEDS.items()}
        self.real = store
        self.log: list[Any] = []
        self.step: dict[str, Any] = {}
        self.clock = [OWNER_NOW]
        self.store = _OwnerStore(store, self.log)
        for door_id, directory, name in OWNER_DOORS.values():
            store.add_door(
                door_id=door_id,
                directory=directory,
                name=name,
                secret=bytes([7]) * 8,
                expires_at=OWNER_NOW + 30 * 86_400,
                now=OWNER_NOW,
            )
        store.put_trust_rule(
            {
                "name": "od",
                "kind": "owner_domain",
                "enabled": True,
                "created_at": OWNER_NOW,
                "changed_at": OWNER_NOW,
                "caps": {},
                "profile": "default",
                "purpose": None,
                "fields": {"domains": [OWNER_DOMAIN]},
            }
        )
        log, world = self.log, self

        class _Door:
            def open_knock(self, door_id: bytes, sealed: bytes, now: int) -> Any:
                log.append(["open_knock", _b64(door_id), len(sealed), now])
                opened = world.step.get("opened", "ok")
                if opened != "ok":
                    raise _core_error(opened)
                return "opened"

        def verify_knock(opened: Any) -> Any:
            got = world.step.get("verify", "ok")
            if got != "ok":
                raise _core_error(got)
            return _Verified(world.step["knock"])

        async def ack(msg_id: str) -> None:
            log.append(["ack", msg_id])

        def audit_knock(**kw: Any) -> None:
            d = kw["decision"]
            log.append(["audit", kw["sender"], kw["msg_id"], kw["size"], str(d), kw["reason"]])

        emitted: list[str] = []

        async def emit(group_id: Any, kind: str, *, cause: str, **data: Any) -> None:
            log.append(["emit", kind, cause, json.loads(json.dumps(data))])
            emitted.append(kind)

        async def apply(path: str, body: Any) -> Any:
            emitted.clear()
            with store.tx():
                result = await body()
                if world.step.get("fail_in_tx"):
                    msg = "failpoint knock.in_tx"
                    raise RuntimeError(msg)
            if emitted:
                log.append(["notify", list(emitted)])
            return result

        def record(group_id: Any, kind: str, cause: str, data: dict[str, Any]) -> Any:
            log.append(["emit", kind, cause, json.loads(json.dumps(data))])
            return kind

        def notify_soon(events: list[Any]) -> None:
            if events:
                log.append(["notify", list(events)])

        async def tell_capped(capped: list[Any]) -> None:
            log.append(["tell_capped", [list(c) for c in capped]])

        def candidates(identity: str, now: int, since: int) -> tuple[Any, ...]:
            log.append(["candidates", identity, now, since])
            return tuple(_introduced(i) for i in world.step.get("introductions", []))

        def pick(rule: str, introductions: tuple[Any, ...]) -> Any:
            log.append(["pick", rule, [i.intro_id for i in introductions]])
            picked = world.step.get("pick")
            return next((i for i in introductions if i.intro_id == picked), None)

        def use(intro: Any, request_id: str) -> dict[str, Any]:
            log.append(["use", intro.intro_id, request_id])
            return {"intro_id": intro.intro_id}

        def used_by(intro_id: str | None) -> tuple[Any, ...]:
            log.append(["used_by", intro_id])
            return tuple(_introduced(i) for i in world.step.get("used_by", []))

        def ends_at(row: dict[str, Any]) -> Any:
            log.append(["ends_at", row["group_id"], row["identity"]])
            return world.step.get("ends_at")

        rules = types.SimpleNamespace(
            active=True,
            serves_restricted=False,
            tell_capped=tell_capped,
            ends_at=ends_at,
        )
        config = types.SimpleNamespace(
            knock_failures_per_sender_per_hour=OWNER_LIMITS["failures"],
            knock_opened_per_door_per_minute=OWNER_LIMITS["opened"],
            knock_ledger_capacity=OWNER_LIMITS["ledger"],
        )
        self.engine = types.SimpleNamespace(
            config=config,
            store=self.store,
            me=self.ids["me"],
            now=lambda: self.clock[0],
            rules=rules,
            listings=types.SimpleNamespace(
                door=lambda door_id: _Door() if world.step.get("door", True) else None
            ),
            client=types.SimpleNamespace(verify_knock=verify_knock),
            safety=types.SimpleNamespace(audit_knock=audit_knock),
            introductions=types.SimpleNamespace(
                candidates=candidates, pick=pick, use=use, used_by=used_by
            ),
            _ack=ack,
            emit=emit,
            _apply=apply,
            _causing=lambda key: contextlib.nullcontext(),
            _record=record,
            _notify_soon=notify_soon,
        )
        s = types.SimpleNamespace(
            _engine=self.engine,
            _store=self.store,
            _now=lambda: self.clock[0],
            _opened=knocks._Windows(knocks.MINUTE_SECS),
            _failures=knocks._Windows(knocks.HOUR_SECS),
            _max_pending=OWNER_LIMITS["max_pending"],
            dropped=0,
            owner_domains=OwnerDomainChecks(cast("Any", self.engine), cast("Any", None)),
            wake=lambda: log.append(["wake"]),
            _approve_soon=lambda request_id: log.append(["approve_soon", request_id]),
        )
        for name in (
            "_load_ledger",
            "on_knock",
            "_ruled",
            "_drop",
            "_record",
            "_recorded",
            "reject",
            "_decide",
            "_audit",
            "_to_human",
            "request_of",
            "_rule_stands",
            "_expired",
        ):
            setattr(s, name, types.MethodType(getattr(knocks.KnockService, name), s))
        s._load_ledger()
        self.service = s

    def knock_fields(self, who: str, n: int, **over: Any) -> dict[str, Any]:
        from agentconnect.runtime.engine import ac_identity_key  # noqa: PLC0415

        identity = self.ids[who]
        fields = {
            "identity": identity,
            "n": n,
            "kp": n,
            "forget_after": self.clock[0] + 3_600,
            "mailbox_id": f"mb-{who}",
            "display_name": who.title(),
            "note": f"note {n}",
            "ts": self.clock[0] - 5,
            "lapses_at": self.clock[0] + 3_600,
            "fingerprint": ac.fingerprint(ac_identity_key(identity)),
        }
        return fields | over


def _owner_tables(store: Any) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored

    def rows(sql: str) -> list[list[Any]]:
        return [[_cell(v) for v in row] for row in db.execute(sql)]

    return {
        "knock_requests": rows("SELECT * FROM knock_requests ORDER BY request_id"),
        "inbox": rows(
            "SELECT sender, msg_id, group_id, state, received_at FROM inbox "
            "WHERE sender LIKE 'knock:%' OR msg_id LIKE 'm-%' ORDER BY sender, msg_id"
        ),
        "knock_ledger": rows("SELECT * FROM knock_ledger ORDER BY knock_id"),
    }


def _owner_decision(d: dict[str, Any] | None) -> Any:
    from agentconnect.runtime.evaluation import Approval, Decision  # noqa: PLC0415

    d = d or {}
    approval = d.get("approval")
    return Decision(
        approval=None if approval is None else Approval(**approval),
        drop=d.get("drop", False),
        capped=[(str(c[0]), str(c[1])) for c in d.get("capped", [])],
        pending=d.get("pending", False),
    )


def _owner_step(world: _OwnerWorld, step: dict[str, Any]) -> dict[str, Any]:
    """Run one step with the evaluation scripted: ``knocks.decide`` and
    ``knocks.still_approves`` are put back after it, so the knock tests that
    run after the vectors in the same process get the real ones."""
    knocks = knocks_module()
    real = (knocks.decide, knocks.still_approves)

    def decide(store: Any, request: Any, *, active: bool, now: int, restricted: bool) -> Any:
        world.log.append(["decide", _request_json(request), now])
        return _owner_decision(step.get("decision"))

    def still_approves(  # noqa: PLR0913 - its signature
        store: Any, request: Any, rule: str, digest: str, *, active: bool, restricted: bool
    ) -> bool:
        world.log.append(["still_approves", _request_json(request), rule, digest])
        return bool(step.get("stands"))

    try:
        setattr(knocks, "decide", decide)  # noqa: B010 - the scripted evaluation
        setattr(knocks, "still_approves", still_approves)  # noqa: B010
        return _run_owner_step(world, step)
    finally:
        setattr(knocks, "decide", real[0])  # noqa: B010 - put back as found
        setattr(knocks, "still_approves", real[1])  # noqa: B010


def _run_owner_step(  # noqa: PLR0912 - one branch per op
    world: _OwnerWorld, step: dict[str, Any]
) -> dict[str, Any]:
    from agentconnect.runtime.engine import DaemonError, TransientError  # noqa: PLC0415

    s, store = world.service, world.real
    world.step, world.clock[0] = step, step.get("at", world.clock[0])
    world.engine.rules.active = step.get("active", True)
    world.log.clear()
    out: dict[str, Any] = dict(step)
    op = step["op"]
    try:
        if op == "knock":
            asyncio.run(s.on_knock(step["env"]))
            out["result"] = None
        elif op == "fetch":
            store.put_owner_domain_fetch(step["domain"], step["fetched_at"], None, step["failure"])
            out["result"] = None
        elif op == "seed":
            store.add_knock_request(step["row"], bytes([9]) * 40)
            out["result"] = None
        elif op == "reject":
            out["result"] = s.reject(step["request_id"])
        else:
            row = store.knock_request(step["request_id"])
            if op == "decide":
                s._decide(row, step["status"], step["kind"])
                out["result"] = None
            elif op == "to_human":
                s._to_human(row)
                out["result"] = None
            elif op == "request_of":
                out["result"] = _request_json(s.request_of(row))
            elif op == "rule_stands":
                out["result"] = s._rule_stands(row)
            else:
                if step.get("connection") is not None:
                    store.add_auto_connection(step["connection"])
                out["result"] = s._expired(row)
    except TransientError as e:
        out["error"] = {"transient": e.reason}
    except DaemonError as e:
        out["error"] = {"code": e.code, "message": str(e)}
    except RuntimeError as e:
        out["error"] = {"raised": type(e).__name__}
    out["log"] = list(world.log)
    out["dropped"] = s.dropped
    out["tables"] = _owner_tables(store)
    return out


def _owner_env(world: _OwnerWorld, n: int, door: str = "a", **over: Any) -> dict[str, Any]:
    sender = over.pop("sender", f"mb-sender-{n}")
    env = {
        "t": "knock",
        "sender": sender,
        "door_id": OWNER_DOORS[door][0],
        "msg_id": f"m-{n}",
        "ct": _b64(bytes([n % 256]) * (48 + n)),
    }
    return env | over


def _owner_cases(world: _OwnerWorld) -> list[dict[str, Any]]:  # noqa: PLR0915 - one list of cases
    now, ids = OWNER_NOW, world.ids
    held: dict[str, Any] = {"decision": None}
    cases: list[dict[str, Any]] = []

    def knock(
        n: int, who: str = "alice", door: str = "a", *, name: str, **over: Any
    ) -> dict[str, Any]:
        env_over = over.pop("env", {})
        fields = world.knock_fields(who, n, **over.pop("fields", {}))
        return {
            "name": name,
            "op": "knock",
            "env": _owner_env(world, n, door, **env_over),
            "knock": fields,
            "door_key": door,
        } | over

    flood = {"sender": "mb-flood"}
    # Dropped before the knock is opened.
    cases.append(knock(1, name="bad_ct_dropped", env={"ct": "!!"}, at=now))
    cases.append(knock(2, name="door_unknown_dropped", at=now + 1) | {"door": False})
    # One sender's knocks fail twice this hour: the next go unopened.
    cases.append(
        knock(3, name="sender_unopenable_fails", env=flood, opened="malformed", at=now + 2)
    )
    cases.append(
        knock(4, name="sender_kp_reused_fails", env=flood, verify="key_package_reused", at=now + 3)
    )
    cases.append(knock(5, name="sender_cut_off_after_two_failures", env=flood, at=now + 4))
    cases.append(
        knock(6, name="sender_still_cut_off", env=flood, verify="credential_mismatch", at=now + 5)
    )
    # Not about the knock: retried, nothing recorded.
    cases.append(knock(8, name="transient_failure_retried", verify="transient", at=now + 70))
    cases.append(knock(9, name="other_failure_retried", verify="other", at=now + 71))
    # A door opens 3 knocks a minute (those that failed count too).
    cases.append(knock(10, name="door_third_open_this_minute", verify="malformed", at=now + 72))
    cases.append(knock(11, name="door_rate_limit_drops_unopened", verify="malformed", at=now + 73))
    # Held for the human.
    cases.append(knock(20, name="held_for_human", at=now + 200) | held)
    # The same knock again: a replay, dropped by the ledger before anything.
    cases.append(
        knock(20, name="replay_dropped_by_ledger", at=now + 201, env={"msg_id": "m-20b"}) | held
    )
    # From this runtime itself.
    cases.append(knock(21, who="me", name="own_knock_dropped", at=now + 202) | held)
    # A request already stored under this knock's id.
    cases.append(
        {
            "name": "seed_request_under_knock_id",
            "op": "seed",
            "row": {
                "request_id": knocks_module().knock_request_id(bytes([22]) * 15 + bytes([0])),
                "knock_id": "seeded",
                "door_id": OWNER_DOORS["a"][0],
                "directory": "directory.example.org",
                "name": "alice",
                "identity": ids["carol"],
                "mailbox_id": "mb-carol",
                "kp_ref": "seeded",
                "ts": now,
                "lapses_at": now + 3_600,
                "received_at": now,
                "status": "rejected",
            },
        }
    )
    cases.append(knock(22, who="bob", name="request_id_stored_dropped", at=now + 400) | held)
    # alice has a knock waiting on the listing: the policy drops another.
    cases.append(knock(23, name="second_wait_on_listing_dropped", at=now + 600) | held)
    # The door's waiting knocks reach the limit (4).
    cases.append(knock(26, who="carol", name="door_waiting_carol_held", at=now + 1_000) | held)
    cases.append(knock(27, who="bob", name="door_waiting_bob_held", at=now + 1_001) | held)
    cases.append(knock(28, who="dave", name="door_waiting_reaches_limit", at=now + 1_002) | held)
    cases.append(knock(29, who="erin", name="door_waiting_full_dropped", at=now + 1_100) | held)
    # A rule at a cap, the human told; an open door that is full.
    cases.append(
        knock(24, who="carol", door="b", name="rule_capped_human_told", at=now + 800)
        | {"decision": {"capped": [["r-cap", "per_day"]]}}
    )
    cases.append(
        knock(25, who="bob", door="b", name="open_door_full_dropped", at=now + 801)
        | {"decision": {"drop": True}}
    )
    # A rule approves: an open door, with an introduction it used.
    approval = {"rule": "r-open", "anchor": "open", "hash": "h-open"}
    intro = {
        "intro_id": "in-1",
        "introducer": ids["carol"],
        "origin": "human",
        "verified": True,
        "eligible": True,
    }
    cases.append(
        knock(30, who="bob", door="b", name="rule_approves_with_introduction", at=now + 1_200)
        | {"decision": {"approval": approval}, "introductions": [intro], "pick": "in-1"}
    )
    # A rule waits for its owner domain's fetch; the claim is checked.
    cases.append(
        {
            "name": "owner_domain_fetch_unreachable",
            "op": "fetch",
            "domain": OWNER_DOMAIN,
            "fetched_at": now + 1_300,
            "failure": "unreachable",
        }
    )
    cases.append(
        knock(
            31,
            who="dave",
            door="b",
            name="rule_waits_for_owner_domain",
            at=now + 1_400,
            fields={"owner_domain": OWNER_DOMAIN},
        )
        | {"decision": {"pending": True}}
    )
    # The rules are off: the claim isn't checked.
    cases.append(
        knock(
            32,
            who="erin",
            door="c",
            name="rules_off_claim_unchecked",
            at=now + 1_500,
            fields={"owner_domain": OWNER_DOMAIN},
        )
        | held
        | {"active": False}
    )
    # A rule's approval, with a claim of a domain no rule allows.
    cases.append(
        knock(
            33,
            who="frank",
            door="c",
            name="rule_approves_unallowed_claim",
            at=now + 1_600,
            fields={"owner_domain": "other.org"},
        )
        | {"decision": {"approval": {"rule": "r-pin", "anchor": "pinned", "hash": "h-pin"}}}
    )
    # Rolled back by a failure in the transaction: the knock is not
    # remembered, and passes when it comes again.
    cases.append(
        knock(
            34,
            who="grace",
            door="c",
            name="tx_failure_rolls_knock_back",
            at=now + 1_700,
            fail_in_tx=True,
        )
        | held
    )
    cases.append(
        knock(34, who="grace", door="c", name="rolled_back_knock_passes", at=now + 1_701) | held
    )
    # The ledger fills (16): the next knocks are dropped.
    ledger = (
        "ledger_last_slot_held",
        "ledger_full_dropped",
        "ledger_full_dropped_again",
        "ledger_full_dropped_third",
    )
    cases.extend(
        knock(40 + i, door="c", name=ledger[i], at=now + 1_800 + 61 * i) | held for i in range(4)
    )
    # The human's decisions.
    pending = knocks_module().knock_request_id(bytes([20]) * 15 + bytes([0]))
    auto = knocks_module().knock_request_id(bytes([30]) * 15 + bytes([0]))
    checking = knocks_module().knock_request_id(bytes([31]) * 15 + bytes([0]))
    cases += [
        {"name": "reject_pending", "op": "reject", "request_id": pending, "at": now + 2_000},
        {
            "name": "reject_again_not_found",
            "op": "reject",
            "request_id": pending,
            "at": now + 2_001,
        },
        {
            "name": "reject_unknown_not_found",
            "op": "reject",
            "request_id": "kn-none",
            "at": now + 2_002,
        },
        {
            "name": "request_of_with_introduction",
            "op": "request_of",
            "request_id": auto,
            "used_by": [intro],
            "at": now + 2_003,
        },
        {
            "name": "request_of_owner_domain",
            "op": "request_of",
            "request_id": checking,
            "at": now + 2_004,
        },
        {
            "name": "rule_still_stands",
            "op": "rule_stands",
            "request_id": auto,
            "stands": True,
            "at": now + 2_005,
        },
        {
            "name": "rule_no_longer_stands",
            "op": "rule_stands",
            "request_id": checking,
            "stands": False,
            "at": now + 2_006,
        },
        {"name": "auto_not_expired", "op": "expired", "request_id": auto, "at": now + 2_007},
        {
            "name": "checking_not_expired",
            "op": "expired",
            "request_id": checking,
            "at": now + 2_007,
        },
        {"name": "auto_to_human", "op": "to_human", "request_id": auto, "at": now + 2_008},
        {
            "name": "to_human_again_only_wakes",
            "op": "to_human",
            "request_id": auto,
            "at": now + 2_009,
        },
        {
            "name": "decide_auto_expired",
            "op": "decide",
            "request_id": auto,
            "status": "expired",
            "kind": "knock_expired",
            "at": now + 2_010,
        },
        {
            "name": "decide_checking_expired",
            "op": "decide",
            "request_id": checking,
            "status": "expired",
            "kind": "knock_expired",
            "at": now + 2_011,
        },
        {
            "name": "decide_twice_does_nothing",
            "op": "decide",
            "request_id": checking,
            "status": "expired",
            "kind": "knock_expired",
            "at": now + 2_012,
        },
    ]
    # Whether the connection a rule made is over: none, one that runs on,
    # one past its end, one ended, one with no end.
    ends = [
        ("no_connection", None, None),
        ("connection_runs_on", None, now + 9_000),
        ("connection_past_end", None, now + 2_100),
        ("connection_ended", now + 2_050, None),
        ("connection_no_end", None, None),
    ]
    for i, (what, ended_at, ends_at) in enumerate(ends):
        request_id, group_id = f"kn-group-{i}", f"g-{i}"
        cases.append(
            {
                "name": f"seed_approving_{what}",
                "op": "seed",
                "row": {
                    "request_id": request_id,
                    "knock_id": f"k-group-{i}",
                    "door_id": OWNER_DOORS["c"][0],
                    "directory": "directory.example.org",
                    "name": "carol",
                    "identity": ids["frank"],
                    "mailbox_id": "mb-frank",
                    "kp_ref": f"kp-group-{i}",
                    "ts": now,
                    "lapses_at": now + 3_600,
                    "received_at": now,
                    "status": "approving",
                    "group_id": group_id,
                },
            }
        )
        step: dict[str, Any] = {
            "name": f"expired_{what}",
            "op": "expired",
            "request_id": request_id,
            "at": now + 2_200,
        }
        if i:
            step["connection"] = {
                "group_id": group_id,
                "identity": ids["frank"],
                "rule": "r-open",
                "anchor": "open",
                "via": "knock",
                "request_id": request_id,
                "rule_hash": "h-open",
                "approved_at": now + 2_000,
                "ended_at": ended_at,
            }
            step["ends_at"] = ends_at
        cases.append(step)
    return cases


def _named(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``steps``, once each has a name of its own: a map row cites one by it."""
    names = [step["name"] for step in steps]
    if len(set(names)) != len(names):
        twice = sorted({n for n in names if names.count(n) > 1})
        raise ValueError(f"step names used twice: {twice}")
    return steps


def knock_owner_vectors() -> dict[str, Any]:
    """The owner's half of ``KnockService`` on a copy of the data-directory
    fixture, for ``testdata/runtime-knock-owner.json``."""
    from agentconnect.store import Store  # noqa: PLC0415

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            world = _OwnerWorld(store)
            setup = {
                "ids": world.ids,
                "doors": OWNER_DOORS,
                "limits": OWNER_LIMITS,
                "now": OWNER_NOW,
            }
            steps = [_owner_step(world, step) for step in _owner_cases(world)]
        finally:
            store.close()
    return {"setup": setup, "steps": _named(steps)}


# -- the owner: approving a knock, and an approval that fails ------------------

APPROVE_NOW = OWNER_NOW + 10 * 86_400
APPROVE_CONFIG = {"default_adapter": "a2a", "display_name": "Owner"}
APPROVE_INSTANCE = "00000000000000aa"
KNOCK_ROWS = (
    "SELECT request_id, knock_id, door_id, directory, name, identity, mailbox_id, kp_ref, "
    "display_name, note, ts, lapses_at, received_at, status, group_id, purpose, decided_at, "
    "rule, anchor, rule_hash, owner_domain, owner_check, intro_id, knock IS NOT NULL "
    "FROM knock_requests ORDER BY request_id"
)
FIXTURE_GROUP = "fIdXQ_h9VnIUKzSKeIp6xw"
ENDED_GROUP = "ZW5kZWQtZ3JvdXAtLS0tLQ"


class _ApproveWorld(_OwnerWorld):
    """The owner world, with what approving a knock needs besides: the
    core's groups, the group's refresh, the outbox's and the invites' wakes
    and the rules' approval scripted and logged; the outbox, the rules'
    expiry, the introductions kept and the invites closed are the real ones
    over the store."""

    def __init__(self, store: Any) -> None:
        from agentconnect.runtime.engine import Engine  # noqa: PLC0415
        from agentconnect.runtime.groups import GroupService  # noqa: PLC0415
        from agentconnect.runtime.introductions import IntroductionService  # noqa: PLC0415
        from agentconnect.runtime.trust import RuleService  # noqa: PLC0415

        super().__init__(store)
        knocks = knocks_module()
        log, world, engine = self.log, self, self.engine
        self.made = 0
        self.msg_ids = 0
        # The tables as the step before left them.
        self.last_tables: dict[str, Any] = {}

        def create_group(name: str, purpose: str) -> bytes:
            log.append(["create_group", name, purpose])
            failed = world.step.get("create")
            if failed is not None:
                e = ac.AgentConnectError(failed["message"])
                e.kind = failed["kind"]  # the binding sets it too
                raise e
            world.made += 1
            return bytes([0xA0 + world.made]) * 16

        def delete_group(gid: bytes) -> None:
            log.append(["delete_group", _b64(gid)])

        def hit(name: str) -> None:
            if world.step.get("failpoint") == name:
                log.append(["failpoint", name])
                msg = f"failpoint {name}"
                raise RuntimeError(msg)

        def approved(group_id: str, via: str, request_id: str) -> list[Any]:
            log.append(["approved", group_id, via, request_id])
            return []

        engine.client.create_group = create_group
        engine.client.delete_group = delete_group
        engine.failpoints = types.SimpleNamespace(hit=hit)
        engine.config.default_adapter = APPROVE_CONFIG["default_adapter"]
        engine.config.display_name = APPROVE_CONFIG["display_name"]
        engine.instance = types.SimpleNamespace(instance_id_hex=APPROVE_INSTANCE)
        engine._refresh = lambda group_id: log.append(["refresh", group_id])
        engine._outbox_wake = types.SimpleNamespace(set=lambda: log.append(["wake_outbox"]))
        engine._enqueue = types.MethodType(Engine._enqueue, engine)
        engine._defer = lambda action: action()
        engine.rules.approved = approved
        engine.rules.expiry = types.MethodType(
            RuleService.expiry, types.SimpleNamespace(_engine=engine)
        )
        engine.introductions.kept = types.MethodType(
            IntroductionService.kept, types.SimpleNamespace(_store=self.store)
        )
        engine.groups = types.SimpleNamespace(
            close_invites=types.MethodType(
                GroupService.close_invites,
                types.SimpleNamespace(_engine=engine, wake=lambda: log.append(["wake_invites"])),
            )
        )
        s = self.service
        for name in (
            "_known",
            "approvals",
            "pending",
            "_pending_request",
            "_purpose",
            "approve",
            "_restricted_rule",
            "_approve_soon",
            "approve_auto",
            "expire_due",
            "add_failed",
        ):
            setattr(s, name, types.MethodType(getattr(knocks.KnockService, name), s))


def _approve_tables(store: Any) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored

    def rows(sql: str) -> list[list[Any]]:
        return [[_cell(v) for v in row] for row in db.execute(sql)]

    return {
        # The knock's secret kept, or not; never its bytes.
        "knock_requests": rows(KNOCK_ROWS),
        # The fixture's own group and the two rows it queued aside.
        "groups": rows(
            f"SELECT * FROM groups WHERE group_id != '{FIXTURE_GROUP}' ORDER BY group_id"  # noqa: S608 - a constant
        ),
        "members": rows(
            f"SELECT * FROM members WHERE group_id != '{FIXTURE_GROUP}' "  # noqa: S608 - a constant
            "ORDER BY group_id, identity"
        ),
        "outbox": rows("SELECT * FROM outbox WHERE seq > 2 ORDER BY seq"),
        "auto_connections": rows("SELECT * FROM auto_connections ORDER BY group_id, identity"),
        "invites": rows("SELECT invite_id, group_id, status FROM invites ORDER BY invite_id"),
    }


def _sql_param(value: Any) -> Any:
    """A parameter of a ``sql`` step: ``{"blob": <b64>}`` for a BLOB."""
    if isinstance(value, dict):
        return _unb64(value["blob"])
    return value


def _approve_step(world: _ApproveWorld, step: dict[str, Any]) -> dict[str, Any]:
    """Run one step with ``knocks.still_approves`` scripted and
    ``knocks.new_msg_id`` counting, both put back after it."""
    knocks = knocks_module()
    real = (knocks.still_approves, knocks.new_msg_id)

    def still_approves(  # noqa: PLR0913 - its signature
        store: Any, request: Any, rule: str, digest: str, *, active: bool, restricted: bool
    ) -> bool:
        world.log.append(["still_approves", _request_json(request), rule, digest])
        return bool(step.get("stands"))

    def new_msg_id() -> str:
        world.msg_ids += 1
        return f"msg-{world.msg_ids}"

    try:
        setattr(knocks, "still_approves", still_approves)  # noqa: B010 - the scripted evaluation
        setattr(knocks, "new_msg_id", new_msg_id)  # noqa: B010 - ids the file can keep
        return _run_approve_step(world, step)
    finally:
        setattr(knocks, "still_approves", real[0])  # noqa: B010 - put back as found
        setattr(knocks, "new_msg_id", real[1])  # noqa: B010


def _run_approve_step(world: _ApproveWorld, step: dict[str, Any]) -> dict[str, Any]:
    from agentconnect.runtime.engine import DaemonError  # noqa: PLC0415

    s, store = world.service, world.real
    world.step, world.clock[0] = step, step.get("at", world.clock[0])
    world.log.clear()
    out: dict[str, Any] = dict(step)
    op, request_id = step["op"], step.get("request_id", "")
    try:
        if op == "sql":
            store._db.execute(step["sql"], [_sql_param(p) for p in step["params"]])
            out["result"] = None
        elif op == "approvals":
            out["result"] = s.approvals()
        elif op == "pending":
            out["result"] = s.pending()
        elif op == "approve":
            out["result"] = s.approve(request_id, step.get("purpose"))
        elif op == "approve_auto":
            out["result"] = s.approve_auto(request_id)
        elif op == "approve_soon":
            out["result"] = s._approve_soon(request_id)
        elif op == "expire_due":
            out["result"] = s.expire_due(step.get("force"))
        elif op == "add_failed":
            out["result"] = s.add_failed(request_id, step["code"])
        else:
            # The caller's transaction rolls back after the failure.
            try:
                with store.tx():
                    s.add_failed(request_id, step["code"])
                    msg = "the caller failed"
                    raise LookupError(msg)
            except LookupError:
                pass
            out["result"] = None
    except DaemonError as e:
        out["error"] = {"code": e.code, "message": str(e)}
    except RuntimeError as e:
        out["error"] = {"raised": type(e).__name__}
    out["log"] = list(world.log)
    # Only the tables this step changed: the rest are as the step before left them.
    tables = _approve_tables(store)
    out["tables"] = {k: v for k, v in tables.items() if world.last_tables.get(k) != v}
    world.last_tables = tables
    return out


def _approve_cases(world: _ApproveWorld) -> list[dict[str, Any]]:  # noqa: PLR0915 - one list of cases
    now, ids = APPROVE_NOW, world.ids
    knocks = knocks_module()
    cases: list[dict[str, Any]] = []

    def rid(n: int) -> str:
        return str(knocks.knock_request_id(bytes([40 + n]) * 16))

    def gid(made: int) -> str:
        return _b64(bytes([0xA0 + made]) * 16)

    def sql(text: str, *params: Any, name: str) -> None:
        cases.append({"name": name, "op": "sql", "sql": text, "params": list(params), "at": now})

    def seed(n: int, who: str, door: str = "a", *, name: str, **over: Any) -> None:
        door_id, directory, listing_name = OWNER_DOORS[door]
        row = {
            "request_id": rid(n),
            "knock_id": f"k-{n}",
            "door_id": door_id,
            "directory": directory,
            "name": listing_name,
            "identity": ids[who],
            "mailbox_id": f"mb-{who}",
            "kp_ref": f"kp-{n}",
            "display_name": who.title(),
            "note": f"note {n}",
            "ts": now - 5,
            "lapses_at": now + 3_600,
            "received_at": now + n,
            "status": "pending",
            "rule": None,
            "anchor": None,
            "rule_hash": None,
            "owner_domain": None,
            "owner_check": None,
            "intro_id": None,
            "group_id": None,
        } | over
        columns = list(row)
        sql(
            f"INSERT INTO knock_requests ({', '.join(columns)}, knock) "  # noqa: S608 - its own columns
            f"VALUES ({', '.join('?' for _ in columns)}, ?)",
            *(row[c] for c in columns),
            # One seeded byte, repeated: a random key-like value trips the
            # secret scan.
            {"blob": _b64(bytes([9]) * 40)},
            name=name,
        )

    def step(op: str, n: int | None = None, at: int = now, *, name: str, **more: Any) -> None:
        case: dict[str, Any] = {"name": name, "op": op, "at": at} | more
        if n is not None:
            case["request_id"] = rid(n)
        cases.append(case)

    listing = (
        "INSERT INTO listings (directory, name, state, content, token, token_expires_at, "
        "created_at, updated_at) "
        "VALUES (?, ?, 'published', ?, 'token', ?, ?, ?)"
    )
    sql(
        listing,
        "directory.example.org",
        "alice",
        '{"description": "Plans trains."}',
        now,
        now,
        now,
        name="seed_listing_alice",
    )
    sql(
        listing,
        "directory.example.org",
        "bob",
        '{"description": "One\\nTwo"}',
        now,
        now,
        now,
        name="seed_listing_bob_two_lines",
    )
    member = (
        "INSERT INTO members (group_id, identity, display_name, role, verified, instances) "
        "VALUES (?, ?, ?, 'member', ?, '[]')"
    )
    sql(member, FIXTURE_GROUP, ids["alice"], "Alice", 1, name="seed_alice_in_group")
    sql(member, FIXTURE_GROUP, ids["bob"], "Bob", 0, name="seed_bob_in_group")
    # A group alice was in that has ended: not one they share.
    sql(
        "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, out_of_sync, "
        "epoch, created_at, last_own_commit_at, msgs_since_commit, hidden, tier) "
        "VALUES (?, 'Ended', '', '{}', 'a2a', 'left', 0, 3, ?, ?, 0, 0, 0)",
        ENDED_GROUP,
        now - 86_400,
        now - 86_400,
        name="seed_ended_group",
    )
    sql(member, ENDED_GROUP, ids["alice"], "Alice", 1, name="seed_alice_in_ended_group")
    sql(
        "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, profile, "
        "purpose, fields) VALUES ('rr', 'open', 1, ?, ?, ?, 'restricted', NULL, '{}')",
        now,
        now,
        '{"lifetime_secs": 7200}',
        name="seed_restricted_rule",
    )
    sql(
        "INSERT INTO introductions (intro_id, group_id, introducer, instance_id, introduced, "
        "issued_at, expires_at, origin, object, sig_key, received_at, status, request_id) "
        "VALUES ('i-1', ?, ?, 'inst-1', ?, ?, ?, 'agent', ?, ?, ?, 'used', ?)",
        FIXTURE_GROUP,
        ids["alice"],
        ids["grace"],
        now - 60,
        now + 600,
        {"blob": _b64(bytes([3]) * 8)},
        {"blob": _b64(bytes([4]) * 8)},
        now - 60,
        rid(7),
        name="seed_used_introduction",
    )
    # Waiting for the human: alice's, bob's (a purpose of two lines),
    # carol's (no listing: no purpose), dave's (close to its lapse), erin's
    # (lapsed).
    seed(1, "alice", name="seed_pending_alice")
    seed(2, "bob", "b", name="seed_pending_bob")
    seed(3, "carol", "c", name="seed_pending_carol")
    seed(4, "dave", name="seed_pending_dave_near_lapse", lapses_at=now + 30)
    seed(5, "erin", name="seed_pending_erin_lapsed", lapses_at=now - 1)
    step("pending", name="pending_counts_waiting")
    # Erin's lapses first; alice is known in the fixture's group.
    step("approvals", name="approvals_lapse_and_list")
    step("pending", name="pending_after_lapse")
    # Not the human's to approve: no such request, one a rule decided, one
    # that lapsed.
    step("approve", 99, name="approve_unknown_not_found")
    step("approve", 5, name="approve_lapsed_not_found")
    # Too close to its lapse: it expires now.
    step("approve", 4, name="approve_near_lapse_expires")
    # A purpose that isn't one line, or too long; then a good one.
    step("approve", 2, name="approve_listing_purpose_two_lines")
    step("approve", 2, name="approve_purpose_too_long", purpose="x" * 501)
    step("approve", 2, name="approve_purpose_line_separator", purpose="Line\u2028two")
    step("approve", 2, name="approve_purpose_bidi", purpose="bidi \u202e")
    # An id that names no knock request at all.
    step("approve", name="approve_not_a_knock", request_id="not-a-knock", purpose="Plans")
    # The core refuses the group; a failure after the group is made deletes
    # it again, and nothing is kept.
    step(
        "approve",
        1,
        name="approve_core_refuses_group",
        create={"kind": "malformed", "message": "malformed purpose"},
    )
    step("approve", 1, name="approve_failure_deletes_group", failpoint="knock_approve.after_group")
    # Approved: the group (hidden, from the knock), its frame and Add queued.
    step("approve", 1, name="approve_creates_group")
    step("approve", 1, name="approve_twice_not_found")
    step("approve", 2, name="approve_with_good_purpose", purpose="Short and to the point")
    step("approve", 3, name="approve_without_listing")
    # A knock with an owner-domain claim, as the human sees it.
    seed(
        14,
        "frank",
        "b",
        name="seed_owner_domain_claim",
        owner_domain=OWNER_DOMAIN,
        owner_check="unreachable",
    )
    step("approvals", name="approvals_show_owner_domain")
    # Rules' decisions: one whose rule stands (with the owner domain), one
    # into the restricted tier with the introduction it used, one whose rule
    # no longer approves, one the core refuses, one too close to its lapse,
    # one a failpoint stops, and one not the rule's.
    seed(
        6,
        "frank",
        name="seed_auto_owner_domain",
        status="auto",
        rule="od",
        anchor="owner_domain",
        rule_hash="h-od",
        owner_domain=OWNER_DOMAIN,
        owner_check="vouched",
    )
    seed(
        7,
        "grace",
        name="seed_auto_with_introduction",
        status="auto",
        rule="rr",
        anchor="open",
        rule_hash="h-rr",
        intro_id="i-1",
    )
    seed(
        8,
        "bob",
        "c",
        name="seed_auto_rule_not_standing",
        status="auto",
        rule="od",
        anchor="owner_domain",
        rule_hash="h-od",
    )
    seed(
        9,
        "carol",
        name="seed_auto_core_refuses",
        status="auto",
        rule="rr",
        anchor="open",
        rule_hash="h-rr",
    )
    seed(
        10,
        "dave",
        "b",
        name="seed_auto_near_lapse",
        status="auto",
        rule="rr",
        anchor="open",
        rule_hash="h-rr",
    )
    seed(
        11,
        "erin",
        "c",
        name="seed_auto_failpoint",
        status="auto",
        rule="rr",
        anchor="open",
        rule_hash="h-rr",
    )
    step("approve_auto", 6, name="auto_approves_owner_domain", stands=True)
    step("approve_auto", 7, name="auto_approves_restricted_intro", stands=True)
    step("approve_auto", 8, name="auto_rule_no_longer_approves", stands=False)
    step(
        "approve_auto",
        9,
        name="auto_core_refuses_group",
        stands=True,
        create={"kind": "malformed", "message": "malformed name"},
    )
    sql(
        "UPDATE knock_requests SET lapses_at = ? WHERE request_id = ?",
        now + 30,
        rid(10),
        name="move_auto_near_lapse",
    )
    step("approve_auto", 10, name="auto_near_lapse_expires", stands=True)
    step(
        "approve_auto",
        11,
        name="auto_failure_deletes_group",
        stands=True,
        failpoint="knock_approve.after_group",
    )
    step(
        "approve_soon",
        11,
        name="approve_soon_absorbs_failure",
        stands=True,
        failpoint="knock_approve.after_group",
    )
    step("approve_auto", 1, name="auto_skips_humans_request", stands=True)
    step("approve_auto", 99, name="auto_skips_unknown_request", stands=True)
    # An approval that fails: alice's group had nobody else in it (it goes,
    # with its invites, the one still registering too); carol is in hers (she
    # is removed again); frank's rule connection ends with it; a caller that
    # rolls back keeps none of it; and nothing is decided twice.
    invite = (
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, status) "
        "VALUES (?, ?, ?, 1, ?, ?)"
    )
    # The failpoint above used a group id: alice's is the second, carol's the fourth.
    sql(invite, "inv-open", gid(2), now + 3_600, now, "open", name="seed_open_invite")
    sql(invite, "inv-new", gid(2), now + 3_600, now, "registering", name="seed_new_invite")
    sql(invite, "inv-used", gid(2), now + 3_600, now, "used", name="seed_used_invite")
    sql(member, gid(4), ids["carol"], "Carol", 0, name="seed_carol_joined")
    step("add_failed_rolled_back", 1, name="add_failed_caller_rolls_back", code="relay_refused")
    step("add_failed", 1, name="add_failed_deletes_lone_group", code="relay_refused")
    step("add_failed", 1, name="add_failed_twice_does_nothing", code="relay_refused")
    step("add_failed", 3, name="add_failed_removes_joined_member", code="too_late")
    step("add_failed", 6, name="add_failed_ends_rule_connection", code="rule_disabled")
    step("add_failed", 99, name="add_failed_unknown_does_nothing", code="lapsed")
    # One approving into a group that has ended: nothing to end there; one
    # waiting for the human, with no group yet.
    seed(15, "alice", name="seed_approving_ended_group", status="approving", group_id=ENDED_GROUP)
    step("add_failed", 15, name="add_failed_into_ended_group", code="lapsed")
    seed(16, "grace", "c", name="seed_pending_no_group")
    step("add_failed", 16, name="add_failed_before_group", code="rule_disabled")
    # A group that holds another instance isn't this instance's alone: kept,
    # with another identity a human invited, or a replica of this one; with
    # this instance alone, it goes.
    in_group = (
        "INSERT INTO members (group_id, identity, display_name, role, verified, instances) "
        "SELECT group_id, ?, 'Them', ?, 0, ? FROM knock_requests WHERE request_id = ?"
    )
    own = {"instance_id": APPROVE_INSTANCE}
    for n, who, what, members in (
        (
            17,
            "dave",
            "invited_member",
            [("ac:v0:invited", "member", [{"instance_id": "00000000000000bb"}])],
        ),
        (
            18,
            "erin",
            "replica",
            [(ids["me"], "owner", [own, {"instance_id": "00000000000000cc"}])],
        ),
        (19, "frank", "own_instance", [(ids["me"], "owner", [own])]),
    ):
        seed(n, who, name=f"seed_group_with_{what}")
        step("approve", n, name=f"approve_group_with_{what}", purpose="Plans")
        for identity, role, instances in members:
            sql(
                in_group,
                identity,
                role,
                json.dumps(instances),
                rid(n),
                name=f"add_{what}_to_group",
            )
        step("add_failed", n, name=f"add_failed_group_with_{what}", code="too_late")
    # Lapsed now: what waits for the human or a rule, and an Add that never
    # got its Welcome out (bob's, given up an hour and five minutes on).
    seed(12, "dave", name="seed_pending_to_lapse", status="pending", lapses_at=now + 100)
    seed(13, "erin", "b", name="seed_checking_to_lapse", status="checking", lapses_at=now + 100)
    step("expire_due", name="expire_due_lapses_waiting", at=now + 100)
    step("expire_due", name="expire_due_lapses_at_the_hour", at=now + 3_894)
    step("expire_due", name="expire_due_gives_up_adds", at=now + 3_895)
    step("expire_due", name="expire_due_nothing_left", at=now + 3_896)
    step("expire_due", name="expire_due_force_unknown", at=now + 3_900, force=rid(99))
    step("approvals", name="approvals_empty_at_end", at=now + 3_900)
    return cases


def knock_approve_vectors() -> dict[str, Any]:
    """The owner's approval of a knock on a copy of the data-directory
    fixture, for ``testdata/runtime-knock-approve.json``."""
    from agentconnect.store import Store  # noqa: PLC0415

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            world = _ApproveWorld(store)
            setup = {
                "ids": world.ids,
                "doors": OWNER_DOORS,
                "limits": OWNER_LIMITS,
                "now": OWNER_NOW,
                "config": APPROVE_CONFIG,
                "instance_id_hex": APPROVE_INSTANCE,
            }
            steps = [_approve_step(world, step) for step in _approve_cases(world)]
        finally:
            store.close()
    return {"setup": setup, "steps": _named(steps)}


# -- the owner: the knock timer's pass --------------------------------------------


class _PassWorld(_ApproveWorld):
    """The approval world, with what the knock timer's pass needs besides:
    the owner-domain fetches and the rules' connections scripted and logged
    (``fetch_due``, ``end_due``, ``next_end``, ``recheck_owner_domains``);
    the decisions, the purges and when the next pass is due are the real
    ones over the store. The knocker's side (``lapse_due``) has no knocks
    here: its port is the knocker's."""

    def __init__(self, store: Any) -> None:
        from agentconnect.runtime.introductions import IntroductionService  # noqa: PLC0415

        super().__init__(store)
        knocks = knocks_module()
        log, world, engine, s = self.log, self, self.engine, self.service

        async def fetch_due(now: int) -> list[str]:
            fetched = [str(d) for d in world.step.get("fetched", [])]
            log.append(["fetch_due", now, fetched])
            return fetched

        def end_due() -> None:
            log.append(["end_due"])

        def next_end() -> Any:
            log.append(["next_end"])
            return world.step.get("next_end")

        async def recheck_owner_domains(fetched: Any) -> None:
            log.append(["recheck_owner_domains", sorted(fetched)])

        engine.rules.end_due = end_due
        engine.rules.next_end = next_end
        engine.rules.recheck_owner_domains = recheck_owner_domains
        engine.client.journal_pending = list
        engine.safety.audit_retention_days = PASS_AUDIT_DAYS
        intros = types.SimpleNamespace(_store=store)
        engine.introductions.purge = types.MethodType(IntroductionService.purge, intros)
        s.owner_domains.fetch_due = fetch_due
        s._approve_soon = lambda request_id: log.append(["approve_soon", request_id])
        for name in (
            "_settle",
            "_owner_domain_pass",
            "_purge",
            "_purge_knocks",
            "_next_due",
            "lapse_due",
            "step",
        ):
            setattr(s, name, types.MethodType(getattr(knocks.KnockService, name), s))


PASS_AUDIT_DAYS = 30


def _pass_tables(store: Any) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored

    def rows(sql: str) -> list[list[Any]]:
        return [[_cell(v) for v in row] for row in db.execute(sql)]

    return _approve_tables(store) | {
        "knock_ledger": rows("SELECT * FROM knock_ledger ORDER BY knock_id"),
        "rule_uses": rows("SELECT rule, at FROM rule_uses ORDER BY rule, at"),
        "open_identities": rows("SELECT rule, mac, at FROM open_identities ORDER BY rule, at"),
        "tier_budgets": rows("SELECT * FROM tier_budgets ORDER BY key"),
        "introductions": rows("SELECT intro_id, status FROM introductions ORDER BY intro_id"),
        "owner_domain_history": rows("SELECT * FROM owner_domain_history ORDER BY 1, 2"),
        "knocks": rows("SELECT knock_id, status, ended_at FROM knocks ORDER BY knock_id"),
    }


def _pass_step(world: _PassWorld, step: dict[str, Any]) -> dict[str, Any]:
    """Run one step with the evaluation scripted (``knocks.decide``,
    ``knocks.still_approves``) and ``knocks.new_msg_id`` counting, all put
    back after it."""
    knocks = knocks_module()
    real = (knocks.decide, knocks.still_approves, knocks.new_msg_id)

    def decide(store: Any, request: Any, *, active: bool, now: int, restricted: bool) -> Any:
        world.log.append(["decide", _request_json(request), now])
        return _owner_decision(step.get("decision"))

    def still_approves(  # noqa: PLR0913 - its signature
        store: Any, request: Any, rule: str, digest: str, *, active: bool, restricted: bool
    ) -> bool:
        world.log.append(["still_approves", _request_json(request), rule, digest])
        return bool(step.get("stands"))

    def new_msg_id() -> str:
        world.msg_ids += 1
        return f"msg-{world.msg_ids}"

    try:
        setattr(knocks, "decide", decide)  # noqa: B010 - the scripted evaluation
        setattr(knocks, "still_approves", still_approves)  # noqa: B010
        setattr(knocks, "new_msg_id", new_msg_id)  # noqa: B010 - ids the file can keep
        return _run_pass_step(world, step)
    finally:
        setattr(knocks, "decide", real[0])  # noqa: B010 - put back as found
        setattr(knocks, "still_approves", real[1])  # noqa: B010
        setattr(knocks, "new_msg_id", real[2])  # noqa: B010


def _run_pass_step(world: _PassWorld, step: dict[str, Any]) -> dict[str, Any]:
    s, store = world.service, world.real
    world.step, world.clock[0] = step, step.get("at", world.clock[0])
    world.log.clear()
    out: dict[str, Any] = dict(step)
    op = step["op"]
    try:
        if op == "sql":
            store._db.execute(step["sql"], [_sql_param(p) for p in step["params"]])
            out["result"] = None
        elif op == "settle":
            capped: list[tuple[str, str]] = []
            outcome = s._settle(store.knock_request(step["request_id"]), capped)
            out["result"] = {"outcome": outcome, "capped": [list(c) for c in capped]}
        elif op == "owner_domain_pass":
            asyncio.run(s._owner_domain_pass())
            out["result"] = None
        elif op == "purge":
            s._purge()
            out["result"] = None
        elif op == "next_due":
            out["result"] = s._next_due()
        else:
            out["result"] = asyncio.run(s.step())
    except RuntimeError as e:
        out["error"] = {"raised": type(e).__name__}
    out["log"] = list(world.log)
    out["tables"] = _pass_tables(store)
    return out


def _pass_cases(world: _PassWorld) -> list[dict[str, Any]]:  # noqa: PLR0915 - one list of cases
    from agentconnect.runtime.owner_domains import HISTORY_RETENTION_SECS  # noqa: PLC0415

    now, ids = PASS_NOW, world.ids
    knocks = knocks_module()
    cases: list[dict[str, Any]] = []

    def rid(n: int) -> str:
        return str(knocks.knock_request_id(bytes([60 + n]) * 16))

    def sql(text: str, *params: Any) -> None:
        cases.append({"op": "sql", "sql": text, "params": list(params), "at": now})

    def seed(n: int, who: str, **over: Any) -> None:
        door_id, directory, name = OWNER_DOORS["a"]
        row = {
            "request_id": rid(n),
            "knock_id": f"k-{n}",
            "door_id": door_id,
            "directory": directory,
            "name": name,
            "identity": ids[who],
            "mailbox_id": f"mb-{who}",
            "kp_ref": f"kp-{n}",
            "display_name": who.title(),
            "note": f"note {n}",
            "ts": now - 5,
            "lapses_at": now + 3_600,
            "received_at": now + n,
            "status": "checking",
            "rule": None,
            "anchor": None,
            "rule_hash": None,
            "owner_domain": OWNER_DOMAIN,
            "owner_check": None,
            "intro_id": None,
            "group_id": None,
        } | over
        columns = list(row)
        sql(
            f"INSERT INTO knock_requests ({', '.join(columns)}, knock) "  # noqa: S608 - its own columns
            f"VALUES ({', '.join('?' for _ in columns)}, ?)",
            *(row[c] for c in columns),
            # One seeded byte, repeated: a random key-like value trips the
            # secret scan.
            {"blob": _b64(bytes([9]) * 40)},
        )

    def step(op: str, n: int | None = None, at: int = now, **more: Any) -> None:
        case: dict[str, Any] = {"op": op, "at": at} | more
        if n is not None:
            case["request_id"] = rid(n)
        cases.append(case)

    fetch = (
        "INSERT INTO owner_domain_fetches (domain, fetched_at, data, failure) "
        "VALUES (?, ?, NULL, ?)"
    )
    approval = {"rule": "od", "anchor": "owner_domain", "hash": "h-od"}
    # Settling a knock that waited for its domain's check: still waiting; a
    # rule approves (with an introduction used); dropped at an open door's
    # cap; to the human, its claim and the check's answer told.
    seed(1, "alice")
    step("settle", 1, decision={"pending": True})
    sql(fetch, OWNER_DOMAIN, now, "not_found")
    step("settle", 1, decision={"approval": approval, "capped": [["open-a", "new_per_hour"]]})
    seed(2, "bob")
    step(
        "settle",
        2,
        decision={"approval": approval},
        introductions=[_intro_json(ids, "intro-1", "bob")],
        pick="intro-1",
    )
    seed(3, "carol")
    step("settle", 3, decision={"drop": True})
    seed(4, "dave")
    step("settle", 4, decision={})
    # The pass: what was fetched, the checking rows settled (one to the
    # human, one by a rule, told once the rules at a cap are), the approval
    # carried out soon after, the connections rechecked.
    seed(5, "alice")
    seed(6, "bob")
    step(
        "owner_domain_pass",
        fetched=[OWNER_DOMAIN],
        decision={"approval": approval, "capped": [["od", "new_per_day"]]},
    )
    seed(7, "carol")
    step("owner_domain_pass", fetched=[], decision={"pending": True})
    # When the next pass is due: the lapses of what waits, a fetch due, the
    # introductions' purge, an approval's give-up, the ledger's forgetting,
    # a rule connection's end; nothing at all.
    step("next_due")
    step("next_due", next_end=now + 60)
    sql("DELETE FROM knock_requests")
    sql("DELETE FROM owner_domain_fetches")
    step("next_due")
    seed(8, "alice", status="approving", ts=now - 100)
    step("next_due")
    # The ledger's first entry still to forget.
    ledger = "INSERT INTO knock_ledger (knock_id, kp_ref, forget_after) VALUES (?, ?, ?)"
    sql(ledger, "lk-1", "kp-l1", now + 500)
    sql(ledger, "lk-0", "kp-l0", now - 10)
    step("next_due")
    # A knock this runtime sent gives up waiting for its Welcome: alone
    # due, it is when the next pass is.
    sql("DELETE FROM knock_requests")
    sql("DELETE FROM knock_ledger")
    sql(
        "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, "
        "listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, created_at, "
        "status) VALUES ('k-sent', 'directory.example.org', 'zed', ?, 'door-z', ?, 'sha', "
        "'none', 'Me', 'm-k', ?, ?, ?, 'sent')",
        ids["me"],
        {"blob": _b64(b"listing")},
        now - 3_858,
        now + 42,
        now - 3_858,
    )
    step("next_due")
    sql("DELETE FROM knocks")
    # The purge: a day of rule uses and open identities, a week of decided
    # requests, the audit's retention of ended connections, the ledger past
    # forgetting, the owner domains' history.
    for at in (now - 2 * 86_400, now - 3_600):
        sql("INSERT INTO rule_uses (rule, at) VALUES ('od', ?)", at)
        sql("INSERT INTO open_identities (rule, mac, at) VALUES ('open-a', ?, ?)", f"m{at}", at)
    seed(9, "bob", status="rejected", decided_at=now - 8 * 86_400)
    seed(10, "carol", status="expired", decided_at=now - 86_400)
    sql(
        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
        "rule_hash, approved_at, ended_at) VALUES ('g-old', ?, 'od', 'owner_domain', 'knock', "
        "'kn-old', 'h-od', ?, ?)",
        ids["dave"],
        now - 40 * 86_400,
        now - (PASS_AUDIT_DAYS + 1) * 86_400,
    )
    history = (
        "INSERT INTO owner_domain_history (domain, identity, directory, name, latest_at) "
        "VALUES (?, ?, 'directory.example.org', 'old-listing', ?)"
    )
    sql(history, OWNER_DOMAIN, ids["bob"], now - 400 * 86_400)
    sql(history, OWNER_DOMAIN, ids["carol"], now - 3_600)
    # A restricted tier's budgets: yesterday's goes, today's stays.
    budget = "INSERT INTO tier_budgets (key, day, used) VALUES (?, ?, 1)"
    sql(budget, "tier/a", now // 86_400 - 1)
    sql(budget, "tier/b", now // 86_400)
    # This runtime's own knocks that ended: a week ago goes, yesterday stays.
    sent = (
        "INSERT INTO knocks (knock_id, directory, name, identity, door_id, listing, "
        "listing_sha256, owner_state, display_name, msg_id, ts, gives_up_at, created_at, "
        "status, ended_at) VALUES (?, 'directory.example.org', 'zed', ?, 'door-z', ?, 'sha', "
        "'none', 'Me', ?, ?, ?, ?, 'lapsed', ?)"
    )
    for n, ended in ((1, now - 8 * 86_400), (2, now - 86_400)):
        sql(
            sent,
            f"sk-{n}",
            ids["me"],
            {"blob": _b64(b"listing")},
            f"m-sk-{n}",
            ended - 9,
            ended - 1,
            ended - 9,
            ended,
        )
    step("purge")
    # A whole pass: nothing due; then a knock that lapsed, a checking one
    # settled, an auto one carried out, and when the next is due.
    step("pass")
    seed(11, "dave", status="pending", lapses_at=now - 1)
    seed(12, "alice")
    seed(13, "bob", status="auto", rule="od", anchor="owner_domain", rule_hash="h-od")
    step("pass", fetched=[OWNER_DOMAIN], decision={}, stands=False)
    # A rule's approval that fails in the pass: its knock goes to the human.
    seed(14, "carol", status="auto", rule="od", anchor="owner_domain", rule_hash="h-od")
    step("pass", stands=True, failpoint="knock_approve.after_group")
    # Two rules' approvals that fail in one pass: one failure doesn't stop
    # the pass, and both knocks go to the human.
    for n, who in ((15, "erin"), (16, "frank")):
        seed(n, who, status="auto", rule="od", anchor="owner_domain", rule_hash="h-od")
    step("pass", stands=True, failpoint="knock_approve.after_group")
    # A rule's decision a crash left, or one whose approval failed for now:
    # the next pass carries it out, and a pass after that does nothing more.
    seed(17, "grace", status="auto", rule="od", anchor="owner_domain", rule_hash="h-od")
    step("pass", stands=True)
    step("pass", stands=True)
    # The owner domains' history a live connection rests on stays however
    # old it is, and so does the connection; a stranger's row as old goes.
    sql(
        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
        "rule_hash, approved_at, owner_domain, directory, name) VALUES ('g-live', ?, 'od', "
        "'owner_domain', 'knock', 'kn-live', 'h-od', ?, ?, 'directory.example.org', "
        "'old-listing')",
        ids["erin"],
        now - 500 * 86_400,
        OWNER_DOMAIN,
    )
    sql(history, OWNER_DOMAIN, ids["erin"], now - 400 * 86_400)
    sql(history, OWNER_DOMAIN, ids["frank"], now - 400 * 86_400)
    step("purge")
    # The introductions' purge alone is due: the next pass wakes for the
    # first to go (its expiry plus 300 s), the purge takes it, and the next
    # pass is due for the other.
    for table in (
        "knock_requests",
        "knocks",
        "knock_ledger",
        "owner_domain_fetches",
        "auto_connections",
        "owner_domain_history",
    ):
        sql(f"DELETE FROM {table}")  # noqa: S608 - the fixture's own tables
    intro = (
        "INSERT INTO introductions (intro_id, group_id, introducer, instance_id, introduced, "
        "issued_at, expires_at, origin, object, sig_key, received_at, status) "
        "VALUES (?, 'g-intro', ?, '0000000000000001', ?, ?, ?, 'human', ?, ?, ?, 'unused')"
    )
    for intro_id, expires in (("intro-gone", now - 400), ("intro-later", now + 100)):
        sql(
            intro,
            intro_id,
            ids["alice"],
            ids["bob"],
            expires - 3_600,
            expires,
            {"blob": _b64(b"{}")},
            # One seeded byte, repeated, as the knocks' blobs above.
            {"blob": _b64(bytes([9]) * 32)},
            expires - 3_600,
        )
    step("next_due")
    step("purge")
    step("next_due")
    # A knock's group keeps its origin, and stays hidden if it was, when
    # the purge takes the decided request row a week later: they live on
    # the group, not the row.
    origin = json.dumps({"kind": "knock", "directory": "directory.example.org", "name": "alice"})
    group = (
        "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
        "last_own_commit_at, policy, hidden, origin) VALUES (?, 'g', 'p', 'a', 'active', ?, 0, "
        "'{}', ?, ?)"
    )
    for n, hidden, status in ((18, 1, "rejected"), (19, 0, "approved")):
        gid = f"g-kept-{n}"
        sql(group, gid, now - 9 * 86_400, hidden, origin)
        seed(n, "alice", status=status, decided_at=now - 8 * 86_400, group_id=gid)
    step("purge")
    # What the purge takes by age, to the second: a row exactly as old as its
    # limit stays, and one a second older goes.
    day, history_kept = 86_400, HISTORY_RETENTION_SECS
    for n, older, who in ((20, 0, "bob"), (22, 1, "carol")):
        at = now - day - older
        sql("INSERT INTO rule_uses (rule, at) VALUES ('od', ?)", at)
        sql("INSERT INTO open_identities (rule, mac, at) VALUES ('open-a', ?, ?)", f"m{at}", at)
        seed(n, who, status="rejected", decided_at=now - 7 * day - older)
        ended = now - 7 * day - older
        sql(
            sent,
            f"sk-{n}",
            ids["me"],
            {"blob": _b64(b"listing")},
            f"m-sk-{n}",
            ended - 9,
            ended - 1,
            ended - 9,
            ended,
        )
        sql(
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
            "rule_hash, approved_at, ended_at) VALUES (?, ?, 'od', 'owner_domain', 'knock', "
            "?, 'h-od', ?, ?)",
            f"g-ended-{n}",
            ids[who],
            f"kn-ended-{n}",
            now - 40 * day,
            now - PASS_AUDIT_DAYS * day - older,
        )
        sql(history, OWNER_DOMAIN, ids[who], now - history_kept - older)
    step("purge")
    return cases


PASS_NOW = APPROVE_NOW + 10 * 86_400


def _intro_json(ids: dict[str, str], intro_id: str, who: str) -> dict[str, Any]:
    return {
        "intro_id": intro_id,
        "introducer": ids[who],
        "origin": "human",
        "verified": True,
        "eligible": True,
    }


def knock_pass_vectors() -> dict[str, Any]:
    """The knock timer's pass on the owner's side, on a copy of the
    data-directory fixture, for ``testdata/runtime-knock-pass.json``."""
    from agentconnect.store import Store  # noqa: PLC0415

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            world = _PassWorld(store)
            setup = {
                "ids": world.ids,
                "doors": OWNER_DOORS,
                "limits": OWNER_LIMITS,
                "now": PASS_NOW,
                "config": APPROVE_CONFIG,
                "audit_retention_days": PASS_AUDIT_DAYS,
            }
            steps = [_pass_step(world, step) for step in _pass_cases(world)]
        finally:
            store.close()
    return {"setup": setup, "steps": steps}


# -- the owner: an approved knock's Add, and its Welcome ------------------------

ADD_MAILBOX = "mb-me"


class _AddWorld(_ApproveWorld):
    """The approval world, with what an approved knock's Add needs besides:
    the core's restoring and adding of the knock, the relay's answer to the
    Welcome, and the group shown to the agent, scripted and logged; the
    outbox's rows are the real store's."""

    def __init__(self, store: Any) -> None:
        from agentconnect.relay import RelayError  # noqa: PLC0415

        super().__init__(store)
        knocks = knocks_module()
        log, world, engine = self.log, self, self.engine

        def restore_knock(secret: bytes) -> Any:
            return ("verified", len(secret))

        def add_knock(gid: bytes, verified: Any) -> dict[str, Any]:
            log.append(["add_knock", _b64(gid), verified[1]])
            failed = world.step.get("core")
            if failed is not None:
                raise _core_error(failed)
            return dict(world.step["built"])

        async def request(frame: dict[str, Any], msg_id: str) -> None:
            log.append(["request", json.loads(json.dumps(frame)), msg_id])
            refused = world.step.get("refuse")
            if refused is not None:
                raise RelayError(refused)

        def reveal_to_agent(group_id: str) -> list[Any]:
            log.append(["reveal", group_id])
            return []

        async def notify(event: Any) -> None:
            log.append(["notify_now", event])

        def hit(name: str) -> None:
            if world.step.get("failpoint") == name:
                log.append(["failpoint", name])
                raise FailpointError(name)

        engine.failpoints = types.SimpleNamespace(hit=hit)
        engine.client.restore_knock = restore_knock
        engine.client.add_knock = add_knock
        engine.options = types.SimpleNamespace(testing=None)
        engine.mailbox = ADD_MAILBOX
        engine._request = request
        engine.reveal_to_agent = reveal_to_agent
        engine._notify = notify
        s = self.service
        for name in ("_core_clock", "build_add", "after_add", "_refused_after_add"):
            setattr(s, name, types.MethodType(getattr(knocks.KnockService, name), s))


def _add_step(world: _AddWorld, step: dict[str, Any]) -> dict[str, Any]:
    """Run one step with ``knocks.still_approves`` scripted and
    ``knocks.new_msg_id`` counting, both put back after it."""
    knocks = knocks_module()
    real = (knocks.still_approves, knocks.new_msg_id)

    def still_approves(  # noqa: PLR0913 - its signature
        store: Any, request: Any, rule: str, digest: str, *, active: bool, restricted: bool
    ) -> bool:
        world.log.append(["still_approves", _request_json(request), rule, digest])
        return bool(step.get("stands"))

    def new_msg_id() -> str:
        world.msg_ids += 1
        return f"msg-{world.msg_ids}"

    try:
        setattr(knocks, "still_approves", still_approves)  # noqa: B010 - the scripted evaluation
        setattr(knocks, "new_msg_id", new_msg_id)  # noqa: B010 - ids the file can keep
        return _run_add_step(world, step)
    finally:
        setattr(knocks, "still_approves", real[0])  # noqa: B010 - put back as found
        setattr(knocks, "new_msg_id", real[1])  # noqa: B010


def _run_add_step(world: _AddWorld, step: dict[str, Any]) -> dict[str, Any]:
    from agentconnect.runtime.engine import DaemonError, TransientError  # noqa: PLC0415

    s, store = world.service, world.real
    world.step, world.clock[0] = step, step.get("at", world.clock[0])
    world.log.clear()
    out: dict[str, Any] = dict(step)
    op, request_id = step["op"], step.get("request_id", "")
    try:
        if op == "sql":
            store._db.execute(step["sql"], [_sql_param(p) for p in step["params"]])
            out["result"] = None
        elif op == "approve":
            out["result"] = s.approve(request_id, step.get("purpose"))
        elif op == "approve_auto":
            out["result"] = s.approve_auto(request_id)
        elif op == "build_add":
            built = s.build_add(_unb64(step["group_id"]), {"request_id": request_id})
            out["result"] = built
        elif op == "refused_after_add":
            out["result"] = s._refused_after_add(request_id, store.knock_request(request_id))
        else:
            row = store.outbox_row(step["seq"])
            group = store.group(step["group_id"])
            payload = json.loads(row.payload) if isinstance(row.payload, str) else row.payload
            intent = payload["intent"]
            asyncio.run(s.after_add(step["seq"], group, intent, payload))
            out["result"] = None
    except DaemonError as e:
        out["error"] = {"code": e.code, "message": str(e)}
    except TransientError as e:
        out["error"] = {"stop": type(e).__name__}
    except FailpointError:
        # The outbox tries the row again, as after a TransientError
        # (engine.TransientFailure).
        out["error"] = {"stop": TransientError.__name__}
    except ac.AgentConnectError as e:
        out["error"] = {"core": str(getattr(e, "kind", ""))}
    except RuntimeError as e:
        out["error"] = {"raised": type(e).__name__}
    out["log"] = list(world.log)
    out["tables"] = _approve_tables(store)
    return out


def _add_cases(world: _AddWorld) -> list[dict[str, Any]]:  # noqa: PLR0915 - one list of cases
    now, ids = APPROVE_NOW, world.ids
    knocks = knocks_module()
    cases: list[dict[str, Any]] = []

    def rid(n: int) -> str:
        return str(knocks.knock_request_id(bytes([60 + n]) * 16))

    def gid(made: int) -> str:
        return _b64(bytes([0xA0 + made]) * 16)

    def sql(text: str, *params: Any) -> None:
        cases.append({"op": "sql", "sql": text, "params": list(params), "at": now})

    def seed(n: int, who: str, **over: Any) -> None:
        door_id, directory, name = OWNER_DOORS["a"]
        row = {
            "request_id": rid(n),
            "knock_id": f"k-{n}",
            "door_id": door_id,
            "directory": directory,
            "name": name,
            "identity": ids[who],
            "mailbox_id": f"mb-{who}",
            "kp_ref": f"kp-{n}",
            "display_name": who.title(),
            "note": f"note {n}",
            "ts": now - 5,
            "lapses_at": now + 3_600,
            "received_at": now + n,
            "status": "pending",
            "rule": None,
            "anchor": None,
            "rule_hash": None,
            "owner_domain": None,
            "owner_check": None,
            "intro_id": None,
            "group_id": None,
        } | over
        columns = list(row)
        sql(
            f"INSERT INTO knock_requests ({', '.join(columns)}, knock) "  # noqa: S608 - its own columns
            f"VALUES ({', '.join('?' for _ in columns)}, ?)",
            *(row[c] for c in columns),
            # One seeded byte, repeated: a random key-like value trips the
            # secret scan.
            {"blob": _b64(bytes([9]) * 40)},
        )

    def step(op: str, n: int | None = None, at: int = now, **more: Any) -> None:
        case: dict[str, Any] = {"op": op, "at": at} | more
        if n is not None:
            case["request_id"] = rid(n)
        cases.append(case)

    built = {
        "epoch": 1,
        "msg_id": "commit-1",
        "routing": ["mb-me"],
        "commit": _b64(bytes([5]) * 12),
        "welcome": _b64(bytes([6]) * 12),
    }
    welcome = {"welcome": _b64(bytes([6]) * 12)}
    outbox_seq = 2  # the fixture's two rows; each approval queues two more

    def add_row(made: int) -> int:
        # An approval queues its group.create frame, then its knock_add.
        return outbox_seq + 2 * made

    def payload(seq: int, n: int, **fields: Any) -> None:
        body = {"intent": {"type": "knock_add", "request_id": rid(n)}} | fields
        sql("UPDATE outbox SET payload = ? WHERE seq = ?", json.dumps(body), seq)

    # Alice's knock approved: its group is the first made.
    seed(1, "alice")
    step("approve", 1, purpose="Plans")
    # The Add built: the knock checked again, then added by the core.
    step("build_add", 1, group_id=gid(1), built=built)
    step("build_add", 1, group_id=gid(1), core="key_package_reused")
    step("build_add", 1, group_id=gid(2), built=built)
    # The last second it may still be added (`>` its lapse less the margin).
    step("build_add", 1, at=now + 3_540, group_id=gid(1), built=built)
    step("build_add", 1, at=now + 3_541, group_id=gid(1), built=built)
    step("build_add", 99, group_id=gid(1), built=built)
    # The Welcome: a retry the relay asks for (the outbox pauses, or tries
    # the row again), its message id kept; then a failpoint after it went
    # out; then sent, and the knock approved and shown to the agent.
    payload(add_row(1), 1, **welcome)
    step("after_add", 1, seq=add_row(1), group_id=gid(1), refuse="rate_limited")
    step("after_add", 1, seq=add_row(1), group_id=gid(1), refuse="internal")
    # The relay's quota for the knocker: sent again later, never failed.
    step("after_add", 1, seq=add_row(1), group_id=gid(1), refuse="quota_exceeded")
    step("after_add", 1, seq=add_row(1), group_id=gid(1), failpoint="knock_add.after_welcome")
    step("after_add", 1, seq=add_row(1), group_id=gid(1))
    step("after_add", 1, seq=add_row(1), group_id=gid(1))
    # Bob's: the relay refuses its Welcome for good.
    seed(2, "bob")
    step("approve", 2, purpose="Plans")
    payload(add_row(2), 2, **welcome)
    step("after_add", 2, seq=add_row(2), group_id=gid(2), refuse="not_member")
    # Carol's: too late for the knocker, who has stopped waiting.
    seed(3, "carol")
    step("approve", 3, purpose="Plans")
    payload(add_row(3), 3, **welcome)
    step("after_add", 3, at=now + 3_836, seq=add_row(3), group_id=gid(3))
    # Dave's: its Welcome already sent; nothing more goes out.
    seed(4, "dave")
    step("approve", 4, purpose="Plans")
    payload(add_row(4), 4, welcome_sent=True, welcome_msg_id="msg-old", **welcome)
    step("after_add", 4, seq=add_row(4), group_id=gid(4))
    # Rules' knocks: one whose rule still approves, one it no longer does,
    # one withdrawn while the Add was on its way, one past its lifetime.
    for n, who in ((5, "erin"), (6, "frank"), (7, "grace"), (8, "bob")):
        seed(n, who, status="auto", rule="od", anchor="owner_domain", rule_hash="h-od")
        step("approve_auto", n, stands=True)
    made = 4
    step("refused_after_add", 5, stands=True)
    step("after_add", 5, seq=add_row(made + 1), group_id=gid(made + 1), stands=True)
    step("after_add", 6, seq=add_row(made + 2), group_id=gid(made + 2), stands=False)
    sql(
        "UPDATE knock_requests SET rule_hash = ? WHERE request_id = ?",
        "withdrawn:rule_removed",
        rid(7),
    )
    step("refused_after_add", 7, stands=True)
    step("after_add", 7, seq=add_row(made + 3), group_id=gid(made + 3), stands=True)
    sql(
        "UPDATE auto_connections SET ended_at = ? WHERE request_id = ?",
        now,
        rid(8),
    )
    step("after_add", 8, seq=add_row(made + 4), group_id=gid(made + 4), stands=True)
    # Not approving any more: nothing.
    step("after_add", 2, seq=add_row(2), group_id=gid(2))
    return cases


def knock_add_vectors() -> dict[str, Any]:
    """An approved knock's Add and Welcome on a copy of the data-directory
    fixture, for ``testdata/runtime-knock-add.json``."""
    from agentconnect.store import Store  # noqa: PLC0415

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            world = _AddWorld(store)
            setup = {
                "ids": world.ids,
                "doors": OWNER_DOORS,
                "limits": OWNER_LIMITS,
                "now": OWNER_NOW,
                "config": APPROVE_CONFIG,
                "mailbox": ADD_MAILBOX,
            }
            steps = [_add_step(world, step) for step in _add_cases(world)]
        finally:
            store.close()
    return {"setup": setup, "steps": steps}


# -- the owner's listing: drafts and previews -----------------------------------

DRAFT_DIRECTORY = "directory.example.org"
OTHER_DIRECTORY = "other.example.org"
DRAFT_RELAY = "relay.example.org"
DRAFT_NOW = START + 30 * 86_400
DRAFT_SEEDS = {"identity": SEED + 3, "key": SEED + 4, "stranger": SEED + 5, "other": SEED + 6}
CARD: dict[str, Any] = {
    "name": "Release planner",
    "description": "Plans release trains.",
    "version": "1.0.0",
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "plan", "name": "Planning", "description": "Plans.", "tags": ["planning"]}],
}
PROVIDER = {"organization": "Example Ltd", "url": "https://example.com"}


class _DraftWorld:
    """A stand-in for the listing manager's engine and store, around the
    real ``ListingManager`` methods (bound with ``types.MethodType``)."""

    def __init__(self) -> None:
        self.identity = ac.Identity._generate_for_testing(DRAFT_SEEDS["identity"])
        self.key = ac.DirectoryKey._generate_for_testing(DRAFT_SEEDS["key"])
        self.stranger = ac.DirectoryKey._generate_for_testing(DRAFT_SEEDS["stranger"])
        self.other = ac.Identity._generate_for_testing(DRAFT_SEEDS["other"])
        self.directories = (
            DirectoryConfig(host=DRAFT_DIRECTORY, keys=(self.key.public_key,), url="https://d"),
            DirectoryConfig(
                host=OTHER_DIRECTORY, keys=(self.stranger.public_key,), url="https://o"
            ),
        )
        config = types.SimpleNamespace(directories=self.directories, relay_host=DRAFT_RELAY)
        config.directory = types.MethodType(Config.directory, config)
        engine = types.SimpleNamespace(config=config, me=self.identity.id, identity=self.identity)
        self.listings: list[dict[str, Any]] = []
        self.groups: list[Any] = []
        self.rules: list[dict[str, Any]] = []
        self.fetched = OwnerFetch(None, "unreachable")
        world = self

        class _Store:
            def listings(self) -> list[dict[str, Any]]:
                return world.listings

            def groups(self) -> list[Any]:
                return world.groups

            def trust_rules(self) -> list[dict[str, Any]]:
                return world.rules

        class _Fetcher:
            async def fetch(self, domain: str) -> OwnerFetch:
                world.asked.append(domain)
                return world.fetched

        self.asked: list[str] = []
        self.issued = 0
        self.manager = types.SimpleNamespace(
            _engine=engine, _store=_Store(), _fetcher=_Fetcher(), _now=lambda: DRAFT_NOW
        )
        for method in ("_draft", "_single", "_warnings", "_owner_file_warning", "preview"):
            setattr(
                self.manager,
                method,
                types.MethodType(getattr(ListingManager, method), self.manager),
            )

    def token(self, *, key: Any = None, **over: Any) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "directory": DRAFT_DIRECTORY,
            "name": "planner",
            "identity": self.identity.id,
            "issued_at": DRAFT_NOW - 86_400,
            "expires_at": DRAFT_NOW + 60 * 86_400,
        } | over
        # A token id from a seed of its own, so the file is the same every run.
        self.issued += 1
        token = (key or self.key)._issue_token_for_testing(SEED + 100 + self.issued, **fields)
        return json.loads(token)


def _api_outcome(call: Any) -> dict[str, Any]:
    try:
        return {"ok": call()}
    except ApiError as e:
        return {"error": {"status": e.status, "code": e.code, "message": str(e)}}


def _draft_json(draft: Any) -> dict[str, Any]:
    info = draft.token_info
    return {
        "directory": draft.entry.host,
        "name": draft.name,
        "token": draft.token.decode(),
        "content": draft.content.decode(),
        "owner_domain": draft.owner_domain,
        "sha256": draft.sha256,
        "token_id": _b64(info["token_id"]),
        "expires_at": info["expires_at"],
    }


def _draft_bodies(w: _DraftWorld) -> list[dict[str, Any]]:
    """Publish requests: each check of ``_draft`` at its refusal, in order,
    and the bodies it takes."""
    good = {"directory": DRAFT_DIRECTORY, "card": CARD, "token": w.token()}
    pinned = w.token(owner_domain="example.com")
    malformed = {k: v for k, v in w.token().items() if k != "sig"}
    bodies: list[dict[str, Any]] = [
        good,
        good | {"directory": "DIRECTORY.Example.org."},
        good | {"owner_domain": "example.com"},
        good | {"owner_domain": None},
        good | {"token": pinned},
        good | {"token": pinned, "owner_domain": "example.com"},
        good | {"token": pinned, "owner_domain": "other.example"},
        good | {"card": CARD | {"provider": PROVIDER}, "owner_domain": "example.com"},
        good | {"card": CARD | {"provider": PROVIDER}},
        good | {"card": CARD | {"skills": []}},
        good | {"card": CARD | {"url": "https://x", "signatures": []}},
        good | {"card": CARD | {"name": ""}},
        good | {"card": CARD | {"name": "x\u202ey"}},
        good | {"card": CARD | {"description": "A human approves every connection."}},
        {"card": CARD, "token": w.token()},
        good | {"directory": 7},
        good | {"card": [CARD]},
        good | {"token": "token"},
        {"directory": DRAFT_DIRECTORY, "card": CARD},
        good | {"owner_domain": 3},
        good | {"directory": "nowhere.example.org"},
        good | {"directory": "not a host"},
        good | {"token": w.token(key=w.stranger)},
        good
        | {
            "directory": OTHER_DIRECTORY,
            "token": w.token(key=w.stranger, directory=OTHER_DIRECTORY),
        },
        good | {"token": malformed},
        good | {"token": w.token() | {"v": 9}},
        good | {"token": w.token() | {"name": "someone-else"}},
        good | {"token": w.token(expires_at=DRAFT_NOW - 1)},
        good | {"token": w.token(issued_at=DRAFT_NOW + 86_400)},
        good | {"token": w.token(directory=OTHER_DIRECTORY)},
        good | {"token": w.token(identity=w.other.id)},
        good | {"token": w.token(expires_at=DRAFT_NOW + 13 * 86_400)},
    ]
    return bodies


def draft_cases(w: _DraftWorld) -> list[dict[str, Any]]:
    return [
        {"body": body, **_api_outcome(lambda b=body: _draft_json(w.manager._draft(b)))}
        for body in _draft_bodies(w)
    ]


def _group(status: str) -> Any:
    return types.SimpleNamespace(status=status)


def preview_cases(w: _DraftWorld) -> list[dict[str, Any]]:
    """``preview``: the one-listing rule, every warning and each owner-file
    answer."""
    good = {"directory": DRAFT_DIRECTORY, "card": CARD, "token": w.token()}
    vouching = json.dumps(
        {
            "v": 0,
            "identities": [
                {
                    "identity": w.identity.id,
                    "fingerprint": w.identity.fingerprint,
                    "listings": [f"{DRAFT_DIRECTORY}/a/planner"],
                }
            ],
        }
    ).encode()
    others = json.dumps({"v": 0, "identities": [{"identity": w.other.id}]}).encode()
    human = good | {"card": CARD | {"description": "Approved by a Human, always."}}
    row = {"directory": DRAFT_DIRECTORY, "name": "planner"}
    elsewhere = {"directory": OTHER_DIRECTORY, "name": "planner"}
    scenes: list[tuple[dict[str, Any], dict[str, Any]]] = [
        (good, {}),
        (good, {"listings": [row | {"state": "published"}]}),
        (
            good,
            {"listings": [elsewhere | {"state": "withdrawn"}, elsewhere | {"state": "expired"}]},
        ),
        *((good, {"listings": [elsewhere | {"state": s}]}) for s in sorted(HOLDING)),
        (good, {"groups": ["active", "active", "left"]}),
        (good, {"groups": ["left"]}),
        (good, {"groups": ["active"]}),
        (human, {}),
        (human, {"rules": [{"enabled": False}]}),
        (human, {"rules": [{"enabled": False}, {"enabled": True}]}),
        (good | {"token": w.token(expires_at=DRAFT_NOW + 14 * 86_400 - 1)}, {}),
        (good | {"token": w.token(expires_at=DRAFT_NOW + 14 * 86_400)}, {}),
        (good | {"owner_domain": "example.com"}, {}),
        (good | {"owner_domain": "example.com"}, {"fetched": [None, "blocked"]}),
        (good | {"owner_domain": "example.com"}, {"fetched": [vouching, None]}),
        (good | {"owner_domain": "example.com"}, {"fetched": [others, None]}),
        (good | {"owner_domain": "example.com"}, {"fetched": [b"{not json", None]}),
        (good | {"token": w.token(owner_domain="example.com")}, {"fetched": [vouching, None]}),
        (good | {"directory": 1}, {}),
    ]
    cases = []
    for body, scene in scenes:
        w.listings = scene.get("listings", [])
        w.groups = [_group(s) for s in scene.get("groups", [])]
        w.rules = scene.get("rules", [])
        data, failure = scene.get("fetched", [None, "unreachable"])
        w.fetched = OwnerFetch(data, failure)
        w.asked = []
        outcome = _api_outcome(lambda b=body: asyncio.run(w.manager.preview(b)))
        state = {
            "listings": w.listings,
            "groups": scene.get("groups", []),
            "rules": w.rules,
            "fetched": {"data": None if data is None else data.decode(), "failure": failure},
        }
        cases.append({"body": body, "state": state, **outcome, "asked": w.asked})
    return cases


def human_approves_cases() -> list[dict[str, Any]]:
    """``trust.says_human_approves``: the phrases in strings of a JSON
    document (values, not keys) or in plain text, through case folding and
    every spacing the pattern reads as one space."""
    texts = [
        "A human approves every knock.",
        "HUMAN APPROVES",
        "human\xa0approves",
        "human \t\n approves",
        "human\u2010approves",
        "human\u2015approves",
        "human\u2212approves",
        "human--approves",
        "human_approves",
        "human\u001capproves",
        "approved by a human",
        "Approved-By-A-Human",
        "human approved",
        "human approve\u017f",
        "human approve\u017f",
        "HUMAN APPROVE\u1e9e",
        "human approve\ufb06t",
        "a human approve\ufb05",
        "huma\u0149 approves",
        "\u1e96uman approves",
        "approved b\u1e99 a human",
        "approved by \u1e9a human",
        "human appro\ufb00ves",
        "humanapproves",
        "huma n approves",
        "nothing to see",
        "",
        "\u0130 human approves",
        "hUmAn ApPrOvEd",
        "human\u200bapproves",
    ]
    docs = [json.dumps({"description": t}) for t in texts]
    docs += [
        json.dumps({"human approves": "no"}),
        json.dumps({"a": [{"b": ["x", "human approves"]}]}),
        json.dumps(["human approved"]),
        json.dumps("human approved"),
        json.dumps(5),
        "{not json: human approves",
        "plain text, approved by a human",
    ]
    return [{"text": t, "says": says_human_approves(t)} for t in texts + docs]


def drafts_vectors() -> dict[str, Any]:
    w = _DraftWorld()
    return {
        "error_status": ERROR_STATUS,
        "context": {
            "now": DRAFT_NOW,
            "relay": DRAFT_RELAY,
            "seeds": DRAFT_SEEDS,
            "directories": [
                {"host": d.host, "keys": [_b64(k) for k in d.keys]} for d in w.directories
            ],
            "identity": w.identity.id,
        },
        "human_approves": human_approves_cases(),
        "drafts": draft_cases(w),
        "previews": preview_cases(w),
    }


# -- the door owner's owner-domain checks ---------------------------------------

DOMAIN_TABLES = {
    "owner_domain_fetches": "domain",
    "owner_domain_history": "domain, identity, directory, name",
}
DOMAINS = ("example.com", "owner.example")


def _domain_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        t: [[_cell(v) for v in row] for row in db.execute(f"SELECT * FROM {t} ORDER BY {order}")]  # noqa: S608
        for t, order in DOMAIN_TABLES.items()
    }


def _owner_files() -> tuple[list[bytes], list[tuple[str, str, str]]]:
    """The owner files of ``testdata/owner-files.json`` (vouching, not
    vouching, revoked, malformed), and the listings they speak of."""
    data = json.loads((ROOT / "testdata" / "owner-files.json").read_text(encoding="utf-8"))
    files: list[bytes] = [str(f["file"]).encode() for f in data["files"]]
    listings: list[tuple[str, str, str]] = sorted(
        {(r["identity"], r["directory"], r["name"]) for f in data["files"] for r in f["results"]}
    )
    return files, listings


def _domain_op(  # noqa: PLR0911, PLR0913, PLR0917 - one branch per call
    rng: random.Random,
    checks: Any,
    store: Any,
    now: int,
    files: list[bytes],
    listings: list[tuple[str, str, str]],
) -> dict[str, Any]:
    """One call, store or ``OwnerDomainChecks``, with random arguments, and
    what it answered."""
    domain = rng.choice(DOMAINS)
    identity, directory, name = rng.choice(listings)
    key = (domain, identity, directory, name)
    op = rng.choice(
        ["put_fetch"] * 3
        + ["check"] * 3
        + ["standing"] * 3
        + ["revoked", "mark_told", "history", "told_failure"]
    )
    listing = {"domain": domain, "identity": identity, "directory": directory, "name": name}
    if op == "put_fetch":
        # The first file vouches for most of the listings: picked more often.
        data = rng.choice([files[0], files[0], files[0], *files, None])
        failure = None if data is not None else rng.choice(["blocked", "timeout", "status"])
        at = now - rng.choice([0, 0, 0, 10, 120, 299, 300, 301, 7200])
        store.put_owner_domain_fetch(domain, at, data, failure)
        args = {
            "domain": domain,
            "at": at,
            "data": None if data is None else data.decode(),
            "failure": failure,
        }
        return {"op": op, "args": args, "result": None}
    if op == "told_failure":
        store.told_owner_domain_failure(domain, now)
        return {"op": op, "args": {"domain": domain, "at": now}, "result": None}
    if op == "check":
        result = checks.check(domain, identity, directory, name, now)
        return {"op": op, "args": listing | {"now": now}, "result": result}
    if op == "standing":
        result = checks.standing(domain, identity, directory, name, now)
        return {"op": op, "args": listing | {"now": now}, "result": result}
    if op == "mark_told":
        at = rng.choice([now, None])
        checks.mark_told(key, at)
        return {"op": op, "args": listing | {"at": at}, "result": None}
    if op == "history":
        seen = checks.history(key)
        return {
            "op": op,
            "args": listing,
            "result": seen or None,
            "negative": checks.negative(seen),
        }
    # revoked: its callers ask only once a fetch made a history.
    if not checks.history(key):
        return {"op": "history", "args": listing, "result": None, "negative": None}
    return {"op": op, "args": listing | {"now": now}, "result": checks.revoked(key, now)}


def _domain_edges(
    checks: Any, store: Any, vouching: bytes, listings: list[tuple[str, str, str]]
) -> list[dict[str, Any]]:
    """Each bound at its edge, before the random calls: a fetch fresh at
    299 seconds and stale at 300, and a connection whose last vouching fetch
    is 7 days old to the second (revoked) or a second younger (not), or
    that no fetch ever vouched for and whose only fetch failed (revoked)."""
    domain, (identity, directory, name) = "edge.example", listings[0]
    key = (domain, identity, directory, name)
    listing = {"domain": domain, "identity": identity, "directory": directory, "name": name}
    steps: list[dict[str, Any]] = []

    def put(at: int, data: bytes | None) -> None:
        failure = None if data is not None else "timeout"
        store.put_owner_domain_fetch(domain, at, data, failure)
        args = {"domain": domain, "at": at, "data": None if data is None else data.decode()}
        steps.append({"op": "put_fetch", "args": args | {"failure": failure}, "result": None})

    def call(op: str, now: int) -> None:
        if op == "revoked":
            result = checks.revoked(key, now)
        else:
            result = getattr(checks, op)(domain, identity, directory, name, now)
        steps.append({"op": op, "args": listing | {"now": now}, "result": result})

    put(START, vouching)
    call("check", START + 300)
    call("check", START + 299)
    put(START + 1, None)
    for now in (START + FAILURE_GRACE_SECS - 1, START + FAILURE_GRACE_SECS):
        call("revoked", now)
        call("standing", now)
    # A listing no fetch ever vouched for, whose only fetches failed: its
    # anchor is gone at once.
    domain = "failing.example"
    key, listing = (domain, identity, directory, name), listing | {"domain": domain}
    put(START + 2, None)
    call("standing", START + 3)
    call("revoked", START + 3)
    return steps


def _domain_negatives(
    checks: Any, store: Any, listings: list[tuple[str, str, str]], at: int
) -> list[dict[str, Any]]:
    """After a fetch that revokes the identity, or one that stops vouching
    for it, failed fetches change nothing, however long they go on, and only
    a later fetch that vouches clears it; and a failed fetch after a vouch,
    within the grace, leaves the vouch standing."""
    identity, directory, name = listings[0]
    vouching = {"v": 0, "identities": [{"identity": identity}]}
    negatives = {
        "revoking.example": {
            "v": 0,
            "identities": [],
            "revoked": [{"identity": identity, "revoked_at": at, "reason": "x"}],
        },
        "silent.example": {"v": 0, "identities": []},
    }
    steps: list[dict[str, Any]] = []
    for domain, negative in negatives.items():
        key = (domain, identity, directory, name)
        listing = {"domain": domain, "identity": identity, "directory": directory, "name": name}

        def fetch(when: int, doc: dict[str, Any] | None, domain: str = domain) -> None:
            data = None if doc is None else json.dumps(doc).encode()
            failure = None if doc is not None else "timeout"
            store.put_owner_domain_fetch(domain, when, data, failure)
            args = {"domain": domain, "at": when, "data": None if data is None else data.decode()}
            steps.append({"op": "put_fetch", "args": args | {"failure": failure}, "result": None})

        def call(op: str, now: int, key: Any = key, listing: Any = listing) -> None:
            result = checks.revoked(key, now) if op == "revoked" else getattr(checks, op)(*key, now)
            steps.append({"op": op, "args": listing | {"now": now}, "result": result})

        for when, doc in ((at, vouching), (at + 60, negative)):
            fetch(when, doc)
            call("check", when)
            call("standing", when)
            call("revoked", when)
        for later in (120, 3600, 86_400):
            fetch(at + later, None)
            call("check", at + later)
            call("standing", at + later)
            call("revoked", at + later)
        fetch(at + 86_460, vouching)
        call("check", at + 86_460)
        call("standing", at + 86_460)
        call("revoked", at + 86_460)
    # A vouch, then a fetch that fails within the grace: still standing.
    domain = "flaky.example"
    key = (domain, identity, directory, name)
    listing = {"domain": domain, "identity": identity, "directory": directory, "name": name}
    for when, data in ((at, json.dumps(vouching).encode()), (at + 300, None)):
        failure = None if data is not None else "timeout"
        store.put_owner_domain_fetch(domain, when, data, failure)
        args = {"domain": domain, "at": when, "data": None if data is None else data.decode()}
        steps.append({"op": "put_fetch", "args": args | {"failure": failure}, "result": None})
        for op in ("check", "standing", "revoked"):
            result = (
                checks.revoked(key, when) if op == "revoked" else getattr(checks, op)(*key, when)
            )
            steps.append({"op": op, "args": listing | {"now": when}, "result": result})
    return steps


# -- which owner domains are fetched, and when ----------------------------------

SCHEDULE_DOMAINS = ("a.example", "b.example", "c.example", "d.example")


class _ScheduleStore:
    """The tables the schedule reads, as a case sets them, and the fetch
    table as the real store keeps it (a new fetch keeps when the human was
    told of a failure)."""

    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state
        self.fetches: dict[str, dict[str, Any]] = {d: dict(f) for d, f in state["fetches"].items()}

    def trust_rules(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.state["rules"]]

    def open_auto_connections(self) -> list[dict[str, Any]]:
        return [dict(c) for c in self.state["autos"]]

    def knock_requests(self, state: str) -> list[dict[str, Any]]:
        if state != "checking":  # the schedule reads only the waiting knocks
            return []
        return [{"owner_domain": d} for d in self.state["checking"]]

    def owner_domain_fetch(self, domain: str) -> dict[str, Any] | None:
        f = self.fetches.get(domain)
        return None if f is None else {"domain": domain} | f

    def put_owner_domain_fetch(
        self, domain: str, at: int, data: bytes | None, failure: str | None
    ) -> None:
        told = self.fetches.get(domain, {}).get("failure_told_at")
        self.fetches[domain] = {
            "fetched_at": at,
            "data": None if data is None else data.decode(),
            "failure": failure,
            "failure_told_at": told,
        }

    def told_owner_domain_failure(self, domain: str, at: int) -> None:
        self.fetches[domain]["failure_told_at"] = at

    def tx(self) -> Any:
        return contextlib.nullcontext()


def _schedule_checks(state: dict[str, Any], events: list[Any]) -> Any:
    """The real ``OwnerDomainChecks`` methods around a stand-in engine: the
    rules on or off, the store above, the clock at the case's ``now``, and
    each domain's fetch as the case scripts it."""
    from agentconnect.runtime.owner_domains import OwnerDomainChecks  # noqa: PLC0415

    async def emit(group_id: str | None, kind: str, *, cause: str, **data: Any) -> None:
        ids = types.SimpleNamespace(_cause=None)
        event_id = Engine._event_id(cast("Engine", ids), group_id, kind, cause, data)
        events.append([kind, json.dumps(data), event_id])

    async def fetch(domain: str) -> OwnerFetch:
        answer = state["answers"].get(domain)
        if answer is None:
            return OwnerFetch(b'{"owner": "file"}', None)
        return OwnerFetch(None, answer)

    store = _ScheduleStore(state)
    engine = types.SimpleNamespace(
        store=store,
        rules=types.SimpleNamespace(active=state["active"]),
        now=lambda: state["now"],
        emit=emit,
    )
    checks = types.SimpleNamespace(
        _engine=engine, _store=store, _fetcher=types.SimpleNamespace(fetch=fetch)
    )
    for name in (
        "_rules", "allowed", "_waiting_domains", "_connected_domains", "_due_at",
        "next_due", "due", "fetch_due", "_tell_failed",
    ):  # fmt: skip
        setattr(checks, name, types.MethodType(getattr(OwnerDomainChecks, name), checks))
    return checks, store


def _schedule_state(rng: random.Random) -> dict[str, Any]:
    now = START + 40 * 86_400
    pick = lambda: rng.sample(SCHEDULE_DOMAINS, rng.randint(0, 3))  # noqa: E731
    rules = [
        {
            "name": f"r{i}",
            "kind": rng.choice(["owner_domain", "owner_domain", "listing"]),
            "enabled": rng.random() < 0.7,
            "fields": {"domains": pick()},
        }
        for i in range(rng.randint(0, 3))
    ]
    autos = [
        {
            "rule": rng.choice(["r0", "r1", "r2", "gone"]),
            "owner_domain": rng.choice([*SCHEDULE_DOMAINS, None]),
        }
        for _ in range(rng.randint(0, 3))
    ]
    fetches = {
        d: {
            "fetched_at": now - rng.choice([0, 299, 300, 301, 6 * 3600 - 1, 6 * 3600, 86_400]),
            "data": None,
            "failure": "timeout",
            "failure_told_at": rng.choice([None, now - 86_400, now - 86_399]),
        }
        for d in rng.sample(SCHEDULE_DOMAINS, rng.randint(0, 4))
    }
    return {
        "now": now,
        "active": rng.random() < 0.8,
        "rules": rules,
        "autos": autos,
        "checking": rng.sample([*SCHEDULE_DOMAINS, None], rng.randint(0, 3)),
        "fetches": fetches,
        "answers": {d: rng.choice(["timeout", "blocked"]) for d in pick()},
    }


def schedule_vectors() -> dict[str, Any]:
    """Which owner domains are fetched, and when, for seeded states of the
    rules, the open connections, the waiting knocks and the last fetches."""
    rng = random.Random(SEED + 13)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(150):
        state = _schedule_state(rng)
        events: list[Any] = []
        checks, store = _schedule_checks(state, events)
        allowed = {d: checks.allowed(d) for d in SCHEDULE_DOMAINS}
        due = checks.due(state["now"])
        nxt = checks.next_due()
        fetched = asyncio.run(checks.fetch_due(state["now"]))
        cases.append(
            state
            | {
                "allowed": allowed,
                "allowed_none": checks.allowed(None),
                "due": due,
                "next_due": None if nxt is None else int(nxt),
                "fetched": fetched,
                "after": store.fetches,
                "events": events,
            }
        )
    return {
        "limits": {
            "check_ttl_secs": CHECK_TTL_SECS,
            "recheck_secs": RECHECK_SECS,
            "max_fetches": MAX_FETCHES,
            "failure_notice_secs": FAILURE_NOTICE_SECS,
        },
        "cases": cases,
    }


# -- the knocker's lookups: a listing checked, a directory searched -------------

KNOCK_DOMAIN = "example.com"


class _KnockWorld:
    """Signed listings (good, and each way one can be refused), owner files
    for ``example.com``, and the stand-in ``KnockService`` that looks them
    up, its directory and owner fetches scripted step by step."""

    def __init__(self) -> None:
        self.plan = _PlanWorld()
        drafts = self.plan.drafts
        self.owner, self.knocker = self.plan.identity, drafts.other
        now, day = PLAN_NOW, 86_400
        door = self.plan.door(now + 3 * day)

        def sign(*, seq: int, issued_at: int, owner_domain: str | None = None, **over: Any) -> Any:
            token = over.pop("token", None) or drafts.token(
                **({"owner_domain": owner_domain} if owner_domain is not None else {})
            )
            return ac.sign_listing_content(
                ac.canonical_listing_content(canonical(over.pop("card", CARD))),
                over.pop("identity", self.owner),
                directory=over.pop("directory", PLAN_DIRECTORY),
                relay=over.pop("relay", DRAFT_RELAY),
                seq=seq,
                issued_at=issued_at,
                token_json=canonical(token),
                door=over.pop("door", door),
                owner_domain=owner_domain,
            )

        card = CARD | {"provider": {"organization": "Example Org", "url": "https://example.com"}}
        self.listings: dict[str, bytes] = {
            "plain": sign(seq=now - 100, issued_at=now - 100).bytes,
            "owned": sign(
                seq=now - 90, issued_at=now - 90, owner_domain=KNOCK_DOMAIN, card=card
            ).bytes,
            "newer": sign(seq=now + 50, issued_at=now - 50).bytes,
            "wrong_relay": sign(
                seq=now - 80, issued_at=now - 80, relay="other-relay.example.org"
            ).bytes,
            "stranger_token": sign(
                seq=now - 70, issued_at=now - 70, token=drafts.token(key=drafts.stranger)
            ).bytes,
            "door_expired": sign(
                seq=now - 60, issued_at=now - 200, door=self.plan.door(now - 10)
            ).bytes,
            "no_door": sign(seq=now - 50, issued_at=now - 50, door=None).bytes,
            # This name, but on the other pinned directory.
            "elsewhere": sign(
                seq=now - 40,
                issued_at=now - 40,
                directory=OTHER_DIRECTORY,
                token=drafts.token(directory=OTHER_DIRECTORY, key=drafts.stranger),
            ).bytes,
            # The directory's token for the name ran out before the listing
            # is read.
            "token_expired": sign(
                seq=now - 30,
                issued_at=now - 30,
                token=drafts.token(issued_at=now - 2 * day, expires_at=now - 10),
            ).bytes,
        }
        # Listings knocked on together: each its own name, owner and door,
        # drawn from seeds of their own so nothing else drawn here moves.
        for i in range(9):
            name = f"listing-{i}"
            owner = ac.Identity._generate_for_testing(SEED + 900 + i)
            seed = hashlib.sha256(f"together/{i}".encode()).digest()
            own_door = ac.Door._derive_for_testing(seed[:16], seed, now + 3 * day)
            token = drafts.key._issue_token_for_testing(
                SEED + 900 + i,
                directory=DRAFT_DIRECTORY,
                name=name,
                identity=owner.id,
                issued_at=DRAFT_NOW - 86_400,
                expires_at=DRAFT_NOW + 60 * 86_400,
            )
            self.listings[name] = sign(
                seq=now - 20,
                issued_at=now - 20,
                identity=owner,
                token=json.loads(token),
                door=own_door,
            ).bytes
        plain = self.listings["plain"]
        if b"Release planner" not in plain:  # the tamper below must change the signed text
            raise ValueError("the card text moved")
        self.listings["tampered"] = plain.replace(b"Release planner", b"Release plannex")
        self.listings["not_json"] = b"not a listing"
        me, listed = self.owner.id, f"{PLAN_DIRECTORY}/a/{PLAN_NAME}"
        other = self.knocker.id
        self.owner_files: dict[str, bytes] = {
            "vouches": canonical({"v": 0, "identities": [{"identity": me, "listings": [listed]}]}),
            "other_listing": canonical(
                {"v": 0, "identities": [{"identity": me, "listings": [f"{PLAN_DIRECTORY}/a/else"]}]}
            ),
            "forged": canonical({"v": 0, "identities": [{"identity": other}]}),
            "revoked": canonical(
                {
                    "v": 0,
                    "identities": [{"identity": me}],
                    "revoked": [{"identity": me, "revoked_at": now - 5, "reason": "superseded"}],
                }
            ),
            "malformed": b"{not json",
        }

    def service(self, store: Any, step: dict[str, Any], clock: list[int]) -> Any:
        """The real lookups around a stand-in engine; the directory and the
        owner fetch answer as ``step`` says."""
        from agentconnect.runtime import knocks  # noqa: PLC0415 - patched below

        world = self

        class _Directory:
            def __init__(self, entry: Any, transport: Any = None) -> None:
                del transport
                self.entry = entry

            async def fetch_listing(self, name: str) -> bytes:
                step["calls"].append(["fetch_listing", self.entry.host, name])
                served = step["served"]
                if isinstance(served, dict):
                    # Knocks started together: a listing each, by name.
                    served = served[name]
                if step.get("together"):
                    # Every knock gets this far before any is counted.
                    await asyncio.sleep(0)
                if isinstance(served, list):
                    raise DirectoryError(served[0], served[1], served[2])
                return world.listings[served]

            async def search(self, q: str | None, skill: str | None) -> dict[str, Any]:
                step["calls"].append(["search", self.entry.host, q, skill])
                answer = step["answer"]
                if isinstance(answer, list):
                    raise DirectoryError(answer[0], answer[1], answer[2])
                return answer

        async def fetch_owner(domain: str) -> OwnerFetch:
            step["calls"].append(["fetch_owner", domain])
            owner = step.get("owner")
            if owner in world.owner_files:
                return OwnerFetch(world.owner_files[owner], None)
            return OwnerFetch(None, owner or "unreachable")

        setattr(knocks, "DirectoryClient", _Directory)  # noqa: B010 - the scripted directory
        pinned = {"all": 2, "one": 1, "none": 0}[step.get("pinned", "all")]
        config = types.SimpleNamespace(
            directories=self.plan.drafts.directories[:pinned],
            relay_host=DRAFT_RELAY,
            knock_domain_check=True,
        )
        config.directory = types.MethodType(Config.directory, config)
        engine = types.SimpleNamespace(
            config=config,
            options=types.SimpleNamespace(directory_transport=None),
            me=step.get("me", self.knocker.id),
        )
        s = types.SimpleNamespace(
            _engine=engine,
            _store=store,
            _fetcher=types.SimpleNamespace(fetch=fetch_owner),
            _now=lambda: clock[0],
            _inspected=collections.OrderedDict(),
        )
        for name in (
            "_ref",
            "_fetch",
            "_verified",
            "_rollback_guard",
            "_owner",
            "_check",
            "_view",
            "_search_entry",
            "search",
            "inspect",
        ):
            setattr(s, name, types.MethodType(getattr(knocks.KnockService, name), s))
        return s


def _knock_step(
    world: _KnockWorld, store: Any, step: dict[str, Any], clock: list[int]
) -> dict[str, Any]:
    clock[0] = step.get("at", PLAN_NOW)
    step = {"calls": []} | step
    # The scripted directory replaces the module's client for this step only:
    # the knock tests that run after the vectors in the same process get the
    # real one back.
    real = knocks_module().DirectoryClient
    try:
        return _run_knock_step(world, store, step, clock)
    finally:
        setattr(knocks_module(), "DirectoryClient", real)  # noqa: B010 - put back as found


def _run_knock_step(
    world: _KnockWorld, store: Any, step: dict[str, Any], clock: list[int]
) -> dict[str, Any]:
    service = world.service(store, step, clock)
    out: dict[str, Any] = {k: v for k, v in step.items() if k != "calls"}
    try:
        if step["op"] == "inspect":
            out["result"] = asyncio.run(service.inspect(step["ref"], step.get("domain_check")))
        elif step["op"] == "search":
            out["result"] = asyncio.run(
                service.search(step.get("directory"), step.get("q"), step.get("skill"))
            )
        elif step["op"] == "fill":
            # Listings of another directory, inspected (none pinned).
            for i in range(step["count"]):
                store.put_listing_seen(
                    {"directory": step["directory"], "name": f"filler-{i}", "seen_at": clock[0]},
                    keep_since=clock[0] - knocks_module().SEEN_RETENTION_SECS,
                    now=clock[0],
                )
            out["result"] = None
        else:
            entry, name = service._ref(step["ref"])
            out["result"] = [entry.host, name]
    except ApiError as e:
        out["error"] = {"status": e.status, "code": e.code, "message": str(e)}
    out["calls"] = step["calls"]
    seen = store.listing_seen(PLAN_DIRECTORY, PLAN_NAME)
    out["seen"] = None if seen is None else {k: _cell(v) for k, v in seen.items()}
    if "filled" in step:
        # Whether the listing a "fill" put there first is still kept.
        out["filler_kept"] = store.listing_seen(step["filled"], "filler-0") is not None
    return out


def _knock_cases(world: _KnockWorld) -> list[dict[str, Any]]:
    now, day = PLAN_NOW, 86_400
    ref = f"{PLAN_DIRECTORY}/a/{PLAN_NAME}"

    def inspect(served: Any, **over: Any) -> dict[str, Any]:
        return {"op": "inspect", "ref": ref, "served": served} | over

    refs = [
        ref,
        f"https://{ref}",
        f"{ref}.json",
        f"https://{ref}.json",
        "DIRECTORY.example.org/a/planner",
        f"{OTHER_DIRECTORY}/a/{PLAN_NAME}",
        "gone.example.org/a/planner",
        "directory.example.org/a/Planner",
        "directory.example.org/a/plan_ner",
        "directory.example.org/planner",
        "http://directory.example.org/a/planner",
        "dir..example.org/a/planner",
        "directory.example.org/a/-planner",
        "directory.example.org/a/",
        "[::1]/a/planner",
        "[zz]/a/planner",
        "a:b:c/a/planner",
        "directory.example.org:443/a/planner",
        # Nothing but a host, /a/ and a name: a query, a fragment, userinfo,
        # a trailing slash, another path or a port out of range is refused
        # before any directory is asked.
        f"{ref}?x=1",
        f"{ref}#top",
        f"user:pass@{ref}",
        f"{ref}/",
        f"{PLAN_DIRECTORY}/b/{PLAN_NAME}",
        f"{PLAN_DIRECTORY}:99999/a/{PLAN_NAME}",
    ]
    cases: list[dict[str, Any]] = [
        {"name": f"ref_{i}", "steps": [{"op": "ref", "ref": r}]} for i, r in enumerate(refs)
    ]
    cases += [
        {"name": "inspect_plain", "steps": [inspect("plain")]},
        {"name": "inspect_twice", "steps": [inspect("plain"), inspect("plain", at=now + 60)]},
        {"name": "not_found", "steps": [inspect(["not_found", 404, ""])]},
        {"name": "withdrawn", "steps": [inspect(["listing_withdrawn", 410, ""])]},
        {"name": "directory_down", "steps": [inspect(["timeout", 0, ""])]},
        # Refused: each check a served listing can fail.
        {"name": "bad_signature", "steps": [inspect("tampered")]},
        {"name": "not_a_listing", "steps": [inspect("not_json")]},
        {
            "name": "mismatch",
            "steps": [{"op": "inspect", "ref": f"{PLAN_DIRECTORY}/a/someone", "served": "plain"}],
        },
        {"name": "mismatch_directory", "steps": [inspect("elsewhere")]},
        {"name": "token_invalid", "steps": [inspect("stranger_token")]},
        {"name": "token_expired", "steps": [inspect("token_expired")]},
        {"name": "wrong_relay", "steps": [inspect("wrong_relay")]},
        {"name": "self_knock", "steps": [inspect("plain", me=world.owner.id)]},
        {"name": "door_expired", "steps": [inspect("door_expired")]},
        {"name": "no_door", "steps": [inspect("no_door")]},
        # A directory that serves an older listing than one seen.
        {"name": "rolled_back", "steps": [inspect("newer"), inspect("plain", at=now + 60)]},
        # Inspecting 1024 listings of another directory in between leaves
        # the mark, its token still live: the older listing is refused.
        {
            "name": "rolled_back_after_many",
            "steps": [
                inspect("newer"),
                {"op": "fill", "directory": "evil.example", "count": 1024, "at": now + 30},
                inspect("plain", at=now + 60),
            ],
        },
        {"name": "moved_forward", "steps": [inspect("plain"), inspect("newer", at=now + 60)]},
        # The owner file: vouching, for another listing, forged for another
        # identity, revoking, malformed, failing; stale, then failed, with time.
        {"name": "owner_vouches", "steps": [inspect("owned", owner="vouches")]},
        {"name": "owner_other_listing", "steps": [inspect("owned", owner="other_listing")]},
        {"name": "owner_forged", "steps": [inspect("owned", owner="forged")]},
        {"name": "owner_revoked", "steps": [inspect("owned", owner="revoked")]},
        {"name": "owner_malformed", "steps": [inspect("owned", owner="malformed")]},
        {"name": "owner_unreachable", "steps": [inspect("owned", owner="timeout")]},
        {"name": "owner_unchecked", "steps": [inspect("owned", domain_check=False)]},
        {
            "name": "owner_goes_stale",
            "steps": [
                inspect("owned", owner="vouches"),
                inspect("owned", owner="timeout", at=now + 2 * day),
                inspect("owned", owner="vouches", at=now + 2 * day + 60),
            ],
        },
        {
            "name": "owner_negative_sticks",
            "steps": [
                inspect("owned", owner="revoked"),
                inspect("owned", owner="timeout", at=now + 60),
                inspect("owned", owner="forged", at=now + 120),
            ],
        },
    ]
    result = {
        "name": "planner",
        "identity": world.owner.id,
        "card": {
            "name": "Planner " + "x" * 100,
            "description": "d" * 600,
            "skills": ["s" * 90] * 20,
        },
        "door": {"state": "open"},
        "key_changed_at": now - 5,
    }
    odd = [
        "not an object",
        {"name": "Bad Name"},
        {"name": "ok-one", "identity": "ac:v0:nope", "door": {"state": "ajar"}},
        {"name": "ok-two", "card": "text", "key_changed_at": True},
        {"name": "ok-three", "door": "open"},
    ]
    cases += [
        {
            "name": "search",
            "steps": [
                {
                    "op": "search",
                    "directory": PLAN_DIRECTORY,
                    "q": "plan",
                    "answer": {"results": [result]},
                }
            ],
        },
        # The directory's owner badge and the card's organization never
        # reach the agent: a result names a listing to inspect, no more.
        {
            "name": "search_drops_the_badge",
            "steps": [
                {
                    "op": "search",
                    "directory": PLAN_DIRECTORY,
                    "q": "plan",
                    "answer": {
                        "results": [
                            result
                            | {
                                "owner": {"domain": KNOCK_DOMAIN, "verified": True},
                                "card": result["card"]
                                | {"provider": {"organization": "Example Org"}},
                            }
                        ]
                    },
                }
            ],
        },
        {
            "name": "search_odd",
            "steps": [
                {
                    "op": "search",
                    "directory": PLAN_DIRECTORY,
                    "skill": "x y",
                    "answer": {"results": [result, *odd]},
                }
            ],
        },
        {
            "name": "search_truncated",
            "steps": [
                {
                    "op": "search",
                    "directory": PLAN_DIRECTORY,
                    "answer": {"results": [result] * 25, "truncated": False},
                }
            ],
        },
        {
            "name": "search_says_truncated",
            "steps": [
                {
                    "op": "search",
                    "directory": PLAN_DIRECTORY,
                    "answer": {"results": [], "truncated": True},
                }
            ],
        },
        {
            "name": "search_no_results",
            "steps": [{"op": "search", "directory": PLAN_DIRECTORY, "answer": {"total": 0}}],
        },
        {
            "name": "search_down",
            "steps": [{"op": "search", "directory": PLAN_DIRECTORY, "answer": ["timeout", 0, ""]}],
        },
        {
            "name": "search_q_long",
            "steps": [
                {
                    "op": "search",
                    "directory": PLAN_DIRECTORY,
                    "q": "q" * 201,
                    "answer": {"results": []},
                }
            ],
        },
        {
            "name": "search_q_edge",
            "steps": [
                {
                    "op": "search",
                    "directory": PLAN_DIRECTORY,
                    "q": "é" * 200,
                    "answer": {"results": []},
                }
            ],
        },
        {
            "name": "search_named",
            "steps": [{"op": "search", "directory": OTHER_DIRECTORY, "answer": {"results": []}}],
        },
        # A pinned directory named in another case is the same directory.
        {
            "name": "search_named_upper",
            "steps": [
                {
                    "op": "search",
                    "directory": PLAN_DIRECTORY.upper(),
                    "skill": "planning",
                    "answer": {"results": [result]},
                }
            ],
        },
        {
            "name": "search_unknown",
            "steps": [{"op": "search", "directory": "gone.example.org", "answer": {"results": []}}],
        },
        {
            "name": "search_bad_host",
            "steps": [{"op": "search", "directory": "a..b", "answer": {"results": []}}],
        },
        {"name": "search_two_pinned", "steps": [{"op": "search", "answer": {"results": []}}]},
        {
            "name": "search_one_pinned",
            "steps": [{"op": "search", "pinned": "one", "answer": {"results": []}}],
        },
        {
            "name": "search_none_pinned",
            "steps": [{"op": "search", "pinned": "none", "answer": {"results": []}}],
        },
        {
            "name": "search_not_a_host",
            "steps": [{"op": "search", "directory": "a b", "answer": {"results": []}}],
        },
    ]
    # A listing seen 90 days ago is still kept when another is inspected; a
    # second older, and it is dropped.
    cases += [
        {
            "name": name,
            "steps": [
                {"op": "fill", "directory": "evil.example", "count": 1, "at": now - age},
                inspect("plain", filled="evil.example"),
            ],
        }
        for name, age in [("seen_90_days_ago", 90 * day), ("seen_longer_ago", 90 * day + 1)]
    ]
    return cases


def knock_lookup_vectors() -> dict[str, Any]:
    """The knocker's lookups (``KnockService``: ``_ref``, ``inspect`` and
    ``search``), case by case on a copy of the data-directory fixture."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    world = _KnockWorld()
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    out = []
    for case in _knock_cases(world):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                clock = [PLAN_NOW]
                steps = [_knock_step(world, store, s, clock) for s in case["steps"]]
            finally:
                store.close()
        out.append({"name": case["name"], "steps": steps})
    return {
        "context": {
            "now": PLAN_NOW,
            "relay": DRAFT_RELAY,
            "knocker": world.knocker.id,
            "directories": [
                {"host": d.host, "keys": [_b64(k) for k in d.keys]}
                for d in world.plan.drafts.directories
            ],
            "listings": {k: _b64(v) for k, v in world.listings.items()},
            "owner_files": {k: _b64(v) for k, v in world.owner_files.items()},
            "request_ids": [
                [_b64(bytes([i]) * 16), knocks_module().knock_request_id(bytes([i]) * 16)]
                for i in range(4)
            ],
            "claims": {
                d: _claim_ok(d)
                for d in [
                    "example.com",
                    "Example.com",
                    "example.com.",
                    "-a.example",
                    "a",
                    "xn--bcher-kva.example",
                ]
            },
            "relay_codes": {
                c: knocks_module().relay_code(c)
                for c in ["auth_failed", "internal", "bad_request", "made_up", ""]
            },
        },
        "cases": out,
    }


# -- the knocker: a knock sent -------------------------------------------------

SEND_MAILBOX = "mb-knocker"
SEND_CONFIG = {"display_name": "Knocker", "max_outgoing": 2, "per_hour": 3}


class _Pending:
    """The core's knock to keep, as the script makes it: the script's id and
    time, and a knock the core made as its secret, so forgetting it reads
    one."""

    def __init__(self, n: int, ts: int, secret: bytes) -> None:
        self.knock_id = bytes([0x50 + n]) * 16
        self.ts = ts
        self.gives_up_at = ts + 3_900
        self._secret = secret

    def to_secret_bytes(self) -> bytes:
        return self._secret


def _template_secret() -> bytes:
    """A knock the core made, kept as a sent knock's secret."""
    rng = random.Random(SEED + 41)  # noqa: S311 - a test identity, from the fixed seed
    identity = ac.Identity._generate_for_testing(rng.getrandbits(63))
    instance = identity._create_instance_for_testing(rng.getrandbits(63), PLAN_NOW)
    client = ac.Client._seeded_for_testing(None, instance.to_secret_bytes(), rng.getrandbits(63))
    client._set_time_for_testing(PLAN_NOW)
    door = ac.Door._derive_for_testing(rng.randbytes(16), rng.randbytes(32), PLAN_NOW + 86_400)
    _, pending = client.create_knock(door.id, door.public_key, "template", ts=PLAN_NOW)
    return bytes(pending.to_secret_bytes())


class _SendWorld(_KnockWorld):
    """The knocker's lookups, with what sending a knock needs besides: the
    core's knock, the outbox, the events and the relay's answer scripted and
    logged; the store and the lookups are the real ones. One service per
    case, so the inspected listings carry from step to step."""

    def send_service(self, store: Any, cur: dict[str, Any], clock: list[int]) -> Any:  # noqa: PLR0915 - one stand-in per call
        from agentconnect.relay import NotConnectedError, RelayError  # noqa: PLC0415

        knocks = knocks_module()
        s = self.service(store, cur, clock)
        engine = s._engine
        log: list[Any] = cur["calls"]
        made = [0]
        secret = _template_secret()

        def create_knock(door_id: bytes, key: bytes, name: str, note: Any, **kw: Any) -> Any:
            cur["calls"].append(
                ["create_knock", _b64(door_id), name, note, kw["ts"], kw["owner_domain"]]
            )
            failed = cur.get("create")
            if failed is not None:
                e = ac.AgentConnectError(failed["message"])
                e.kind = failed["kind"]  # the binding sets it too
                raise e
            made[0] += 1
            return f"sealed-{made[0]}".encode(), _Pending(made[0], kw["ts"], secret)

        def forget_knock(pending: Any) -> None:
            cur["calls"].append(["forget_knock"])

        def hit(name: str) -> None:
            if cur.get("failpoint") == name:
                cur["calls"].append(["failpoint", name])
                msg = f"failpoint {name}"
                raise RuntimeError(msg)

        def enqueue(kind: str, group_id: Any, payload: dict[str, Any]) -> int:
            seq = store.enqueue(kind, group_id, payload, clock[0])
            cur["calls"].append(["wake_outbox"])
            return int(seq)

        def record(group_id: Any, kind: str, cause: str, data: dict[str, Any]) -> Any:
            cur["calls"].append(["emit", kind, cause, json.loads(json.dumps(data))])
            return kind

        def notify_soon(events: list[Any]) -> None:
            if events:
                cur["calls"].append(["notify", list(events)])

        async def notify(event: Any) -> None:
            cur["calls"].append(["notify", [event]])

        async def request(frame: dict[str, Any], msg_id: str, on_sent: Any = None) -> None:
            cur["calls"].append(["request", json.loads(json.dumps(frame)), msg_id])
            if cur.get("down"):
                # The link went down before the frame reached the socket.
                raise NotConnectedError("down")
            if not cur.get("unsent") and on_sent is not None:
                on_sent()
            refused = cur.get("refuse")
            if refused is not None:
                raise RelayError(refused[0], refused[1])

        engine.config.knock_agent_may_knock = False
        engine.config.knock_max_outgoing = SEND_CONFIG["max_outgoing"]
        engine.config.knock_per_hour = SEND_CONFIG["per_hour"]
        engine.config.display_name = SEND_CONFIG["display_name"]
        engine.mailbox = SEND_MAILBOX
        engine.client = types.SimpleNamespace(create_knock=create_knock, forget_knock=forget_knock)
        engine.failpoints = types.SimpleNamespace(hit=hit)
        engine._enqueue = enqueue
        engine._record = record
        engine._notify_soon = notify_soon
        engine._notify = notify
        engine._request = request
        engine._pulse = lambda: cur["calls"].append(["pulse"])
        engine._core_clock = contextlib.nullcontext
        s._knock_lock = asyncio.Lock()
        s.wake = lambda: cur["calls"].append(["wake"])
        s._core_clock = contextlib.nullcontext
        s._store = store
        for name in (
            "knock",
            "_claim",
            "claimed_domain",
            "claim_domain",
            "_limits",
            "_cached",
            "_knock",
            "send_frame",
            "_forget",
            "_fail",
            "_end",
            "waiting",
            "knocks",
        ):
            setattr(s, name, types.MethodType(getattr(knocks.KnockService, name), s))
        del log
        return s


def _send_tables(store: Any) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored

    def rows(sql: str) -> list[list[Any]]:
        return [[_cell(v) for v in row] for row in db.execute(sql)]

    return {
        "knocks": rows(
            "SELECT knock_id, directory, name, identity, door_id, listing_sha256, owner_domain, "
            "owner_state, display_name, msg_id, ts, gives_up_at, created_at, sent_once, status, "
            "reason, group_id, ended_at, secret IS NOT NULL FROM knocks ORDER BY created_at, "
            "knock_id"
        ),
        "outbox": rows(
            "SELECT seq, kind, group_id, payload FROM outbox WHERE seq > 2 ORDER BY seq"
        ),
        "claim": rows("SELECT value FROM kv WHERE key = 'knock/owner_domain'"),
    }


def _knock_together(s: Any, refs: list[str]) -> list[Any]:
    """Knocks the human started together, each on its own listing: what
    each answered, in the order they were started."""

    async def together() -> list[Any]:
        return await asyncio.gather(*(s.knock(r, human=True) for r in refs), return_exceptions=True)

    return [
        {"status": r.status, "code": r.code} if isinstance(r, ApiError) else r
        for r in asyncio.run(together())
    ]


def _send_step(  # noqa: PLR0912, PLR0913, PLR0915, PLR0917 - one branch per op; the case's world, service, store and clock
    world: _SendWorld,
    s: Any,
    store: Any,
    cur: dict[str, Any],
    step: dict[str, Any],
    clock: list[int],
) -> dict[str, Any]:
    from agentconnect.relay import NotConnectedError  # noqa: PLC0415
    from agentconnect.runtime.engine import RateLimitedError  # noqa: PLC0415

    knocks = knocks_module()
    clock[0] = step.get("at", PLAN_NOW)
    cur.clear()
    cur.update({"calls": []} | step)
    s._engine.config.knock_agent_may_knock = step.get("agent_may_knock", False)
    s._engine.config.knock_max_outgoing = step.get("max_outgoing", SEND_CONFIG["max_outgoing"])
    s._engine.config.knock_per_hour = step.get("per_hour", SEND_CONFIG["per_hour"])
    s._engine.me = step.get("me", world.knocker.id)
    real = (knocks.DirectoryClient, knocks.new_msg_id)
    ids = [0]

    def new_msg_id() -> str:
        ids[0] += 1
        return f"msg-{clock[0]}-{ids[0]}"

    out: dict[str, Any] = dict(step)
    try:
        setattr(knocks, "new_msg_id", new_msg_id)  # noqa: B010 - ids the file can keep
        op = step["op"]
        if op == "inspect":
            out["result"] = asyncio.run(s.inspect(step["ref"], step.get("domain_check")))
        elif op == "knock":
            out["result"] = asyncio.run(
                s.knock(
                    step["ref"],
                    listing_sha256=step.get("sha"),
                    display_name=step.get("display_name"),
                    note=step.get("note"),
                    domain_check=step.get("domain_check"),
                    human=step.get("human", True),
                    owner_domain=step.get("owner_domain"),
                )
            )
        elif op == "claim":
            out["result"] = s.claim_domain(step.get("domain"))
        elif op == "claimed":
            out["result"] = s.claimed_domain()
        elif op == "knocks":
            out["result"] = s.knocks()
        elif op == "knock_all":
            out["result"] = _knock_together(s, step["refs"])
        elif op == "end":
            # The newest knock ends (as a lapse, say) before its frame runs.
            (row,) = store._all("SELECT knock_id FROM knocks ORDER BY created_at DESC LIMIT 1")
            store.end_knock(row[0], step["status"], clock[0])
            out["result"] = None
        elif op == "send":
            payload = store.outbox_row(step["seq"]).payload
            out["result"] = asyncio.run(s.send_frame(payload))
        else:
            out["result"] = s.waiting()
    except ApiError as e:
        out["error"] = {"status": e.status, "code": e.code, "message": str(e)}
    except (RateLimitedError, NotConnectedError) as e:
        out["error"] = {"stop": type(e).__name__}
    except RuntimeError as e:
        out["error"] = {"raised": type(e).__name__}
    finally:
        setattr(knocks, "DirectoryClient", real[0])  # noqa: B010 - put back as found
        setattr(knocks, "new_msg_id", real[1])  # noqa: B010
    out["calls"] = cur["calls"]
    out["tables"] = _send_tables(store)
    return out


def _send_cases(world: _SendWorld) -> list[dict[str, Any]]:
    now = PLAN_NOW
    ref = f"{PLAN_DIRECTORY}/a/{PLAN_NAME}"
    plain_sha = hashlib.sha256(world.listings["plain"]).hexdigest()

    def knock(**over: Any) -> dict[str, Any]:
        return {"op": "knock", "ref": ref, "served": "plain"} | over

    cases: list[dict[str, Any]] = [
        # Knocked: checked, built, queued and told; it waits.
        {"name": "knocked", "steps": [knock(note="hello"), {"op": "waiting"}]},
        # The agent knocks only where the config lets it, and never claims.
        {"name": "agent_not_allowed", "steps": [knock(human=False)]},
        {"name": "agent_allowed", "steps": [knock(human=False, agent_may_knock=True)]},
        {
            "name": "agent_claims",
            "steps": [knock(human=False, agent_may_knock=True, owner_domain="example.com")],
        },
        # The human's claim: kept, used, stopped; one not in the form refused.
        {
            "name": "claimed",
            "steps": [
                {"op": "claimed"},
                {"op": "claim", "domain": "example.com"},
                knock(),
                {"op": "claim", "domain": None},
                {"op": "claim", "domain": "Example.com"},
                {"op": "claimed"},
            ],
        },
        {"name": "claim_named", "steps": [knock(owner_domain="example.org")]},
        {"name": "claim_bad", "steps": [knock(owner_domain="example.com.")]},
        # As inspected: the cached listing knocked on, or one that changed.
        {
            "name": "as_inspected",
            "steps": [
                {"op": "inspect", "ref": ref, "served": "plain"},
                knock(sha=plain_sha, served=["timeout", 0, ""], at=now + 60),
            ],
        },
        {
            "name": "inspected_too_long_ago",
            "steps": [
                {"op": "inspect", "ref": ref, "served": "plain"},
                knock(sha=plain_sha, at=now + 601),
            ],
        },
        {"name": "changed", "steps": [knock(sha="0" * 64)]},
        {"name": "no_door", "steps": [knock(served="no_door")]},
        # A lying directory gets nothing sent: knock refuses each listing
        # inspect refuses, with the same answer, nothing built, kept or
        # queued.
        *[
            {"name": f"lying_{served}", "steps": [knock(served=served)]}
            for served in (
                "tampered",
                "stranger_token",
                "token_expired",
                "wrong_relay",
                "door_expired",
            )
        ],
        {
            "name": "lying_mismatch",
            "steps": [knock(ref=f"{PLAN_DIRECTORY}/a/someone", served="plain")],
        },
        # One waits already; one per door in ten minutes; the limits.
        {"name": "already_pending", "steps": [knock(), knock(at=now + 10)]},
        {
            "name": "door_repeat",
            "steps": [
                knock(),
                {"op": "send", "seq": 3, "refuse": ["bad_request", ""], "at": now + 5},
                knock(at=now + 60),
                knock(at=now + 601),
            ],
        },
        # The core refuses: a door key it can't use, or a bad name or note.
        {
            "name": "bad_door_key",
            "steps": [knock(create={"kind": "bad_door_key", "message": "bad door key"})],
        },
        {
            "name": "bad_note",
            "steps": [knock(create={"kind": "invalid_knock", "message": "invalid knock: note"})],
        },
        # Failing after the core built it: its keys forgotten, nothing kept.
        {"name": "failpoint", "steps": [knock(failpoint="knock_send.after_core")]},
        # Sent: the relay took it; a retry after it reached the socket; one
        # refused before the relay read it (paused); refused for good; one
        # too close to its lapse to send; one that isn't waiting.
        {
            "name": "sent",
            "steps": [
                knock(),
                {"op": "send", "seq": 3, "at": now + 5},
                {"op": "send", "seq": 3, "at": now + 6},
                {"op": "waiting", "at": now + 7},
            ],
        },
        {
            "name": "resent",
            "steps": [
                knock(),
                {"op": "send", "seq": 3, "refuse": ["internal", ""], "unsent": True, "at": now + 1},
                knock(served="plain", at=now + 2),
            ],
        },
        {
            "name": "paused",
            "steps": [
                knock(),
                {"op": "send", "seq": 3, "refuse": ["rate_limited", "send rate exceeded"]},
            ],
        },
        {
            "name": "retried_after_sent",
            "steps": [
                knock(),
                {"op": "send", "seq": 3, "refuse": ["internal", "x"], "at": now + 1},
            ],
        },
        {
            "name": "rate_limited_after_sent",
            "steps": [
                knock(),
                {"op": "send", "seq": 3, "unsent": False, "at": now + 1},
                {"op": "send", "seq": 3, "refuse": ["rate_limited", ""], "at": now + 2},
            ],
        },
        {
            "name": "refused_for_good",
            "steps": [
                knock(),
                {"op": "send", "seq": 3, "refuse": ["not_found", ""]},
                {"op": "knocks"},
            ],
        },
        {
            "name": "stale",
            "steps": [knock(), {"op": "send", "seq": 3, "at": now + 3_300}],
        },
        # Each refusal that ends a knock: failed, its keys forgotten and its
        # secret deleted, the human told with the code.
        *[
            {
                "name": f"refused_{code}",
                "steps": [
                    knock(),
                    {"op": "send", "seq": 3, "refuse": [code, ""], "at": now + 1},
                    {"op": "knocks", "at": now + 2},
                ],
            }
            for code in ("door_not_open", "too_large", "bad_request")
        ],
        # The link went down before the frame reached the socket: never
        # taken as maybe delivered, so the relay's rate_limited to the next
        # send fails it rather than counting it sent.
        {
            "name": "never_left",
            "steps": [
                knock(),
                {"op": "send", "seq": 3, "down": True, "at": now + 1},
                {"op": "send", "seq": 3, "refuse": ["rate_limited", ""], "at": now + 2},
            ],
        },
        # Knocks started together count against each other: the waiting
        # limit, the hourly limit, and never a ninth waiting.
        *[
            {
                "name": name,
                "steps": [
                    {
                        "op": "knock_all",
                        "refs": [f"{PLAN_DIRECTORY}/a/listing-{i}" for i in range(n)],
                        "served": {f"listing-{i}": f"listing-{i}" for i in range(n)},
                        "together": True,
                    }
                    | limits
                ],
            }
            for name, n, limits in (
                ("together_outgoing", 5, {"max_outgoing": 2, "per_hour": 10}),
                ("together_hourly", 5, {"max_outgoing": 8, "per_hour": 3}),
                ("together_ninth", 9, {"max_outgoing": 8, "per_hour": 20}),
            )
        ],
        # A knock that ended (lapsed) before its frame ran: the frame fails
        # and nothing is sent.
        {
            "name": "ended_before_its_frame",
            "steps": [
                knock(),
                {"op": "end", "status": "lapsed", "at": now + 1},
                {"op": "send", "seq": 3, "at": now + 2},
            ],
        },
        # Refused for the relay's frame rate before it was read: kept
        # queued, and the next send that goes through marks it sent.
        {
            "name": "paused_frame_rate",
            "steps": [
                knock(),
                {"op": "send", "seq": 3, "refuse": ["rate_limited", "frame rate exceeded"]},
                {"op": "send", "seq": 3, "at": now + 1},
                {"op": "knocks", "at": now + 2},
            ],
        },
        # The limits: as many waiting as the config lets (here one), and
        # three an hour.
        {
            "name": "limits",
            "steps": [
                knock(max_outgoing=1),
                knock(max_outgoing=1, at=now + 10),
                {"op": "send", "seq": 3, "refuse": ["not_found", ""], "at": now + 11},
                knock(at=now + 700),
                {"op": "send", "seq": 4, "refuse": ["not_found", ""], "at": now + 701},
                knock(at=now + 1_400),
                {"op": "send", "seq": 5, "refuse": ["not_found", ""], "at": now + 1_401},
                knock(at=now + 2_100),
                # This runtime's own knocks, oldest first, each as it ended.
                {"op": "knocks", "at": now + 2_101},
            ],
        },
        # A second before "stale": sent.
        {
            "name": "not_stale_yet",
            "steps": [knock(), {"op": "send", "seq": 3, "at": now + 3_299}],
        },
    ]
    return cases


def knock_send_vectors() -> dict[str, Any]:
    """The knocker's knocks sent (``KnockService``: ``knock``, the claim,
    ``send_frame`` and ``_end``), case by case on a copy of the
    data-directory fixture."""
    world = _SendWorld()
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    # Each case's service scripts the module's directory client: put back
    # as found after the last, for the knock tests that run after.
    real = knocks_module().DirectoryClient
    try:
        out = _send_case_steps(world, key)
    finally:
        setattr(knocks_module(), "DirectoryClient", real)  # noqa: B010 - put back as found
    return _send_vectors_out(world, out)


def _send_case_steps(world: _SendWorld, key: bytes) -> list[dict[str, Any]]:
    from agentconnect.store import Store  # noqa: PLC0415

    out = []
    for case in _send_cases(world):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                clock = [PLAN_NOW]
                cur: dict[str, Any] = {"calls": []}
                s = world.send_service(store, cur, clock)
                steps = [_send_step(world, s, store, cur, step, clock) for step in case["steps"]]
            finally:
                store.close()
        out.append({"name": case["name"], "steps": steps})
    return out


def _send_vectors_out(world: _SendWorld, out: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "context": {
            "now": PLAN_NOW,
            "mailbox": SEND_MAILBOX,
            "config": SEND_CONFIG,
            "knocker": world.knocker.id,
            "relay": DRAFT_RELAY,
            "directories": [
                {"host": d.host, "keys": [_b64(k) for k in d.keys]}
                for d in world.plan.drafts.directories
            ],
            "listings": {k: _b64(v) for k, v in world.listings.items()},
            "owner_files": {k: _b64(v) for k, v in world.owner_files.items()},
        },
        "cases": out,
    }


# -- the knocker: a knock's Welcome ---------------------------------------------

WELCOME_GROUP = _b64(bytes([0xC1]) * 16)
WELCOME_META = {"name": "Release planner", "purpose": "Plans release trains."}


class _ScriptedPending:
    """``ac.PendingKnock`` as the script makes it: restored from a knock the
    core made, under the sent knock's id; its Welcome is the one wrapped for
    that id."""

    def __init__(self, secret: bytes) -> None:
        self.knock_id = _unb64(json.loads(secret)["knock_id"])

    @staticmethod
    def from_secret_bytes(secret: bytes) -> _ScriptedPending:
        return _ScriptedPending(bytes(secret))

    def unwrap_welcome(self, wrapped: bytes) -> bytes:
        if bytes(wrapped) != b"welcome-" + _b64(self.knock_id).encode():
            msg = "welcome auth"
            raise ac.AgentConnectError(msg)
        return b"welcome"


def _knock_secret(template: bytes, knock_id: bytes) -> bytes:
    """The template knock, as kept under ``knock_id``."""
    knock = json.loads(template)
    knock["knock_id"] = _b64(knock_id)
    return canonical(knock)


class _WelcomeWorld(_SendWorld):
    """The send world, with what a knock's Welcome needs besides: the core's
    unwrap and join, its group's meta and epoch, the journal, the group's
    refresh and the follow-ups after the join scripted and logged; the store
    is the real one."""

    def welcome_service(self, store: Any, cur: dict[str, Any], clock: list[int]) -> Any:  # noqa: PLR0915 - one stand-in per call
        knocks = knocks_module()
        s = self.send_service(store, cur, clock)
        engine = s._engine
        template = _template_secret()

        def create_knock(door_id: bytes, key: bytes, name: str, note: Any, **kw: Any) -> Any:
            cur["calls"].append(
                ["create_knock", _b64(door_id), name, note, kw["ts"], kw["owner_domain"]]
            )
            n = len(store.knocks()) + 1
            knock_id = bytes([0x50 + n]) * 16
            pending = _Pending(n, kw["ts"], _knock_secret(template, knock_id))
            return f"sealed-{n}".encode(), pending

        def join_knock(pending: Any, identity: str, name: str, wrapped: bytes, **kw: Any) -> bytes:
            cur["calls"].append(
                [
                    "join_knock",
                    _b64(pending.knock_id),
                    identity,
                    name,
                    kw["key"],
                    json.loads(kw["context"]),
                    sorted(_b64(g) for g in kw["known"]),
                ]
            )
            failed = cur.get("join")
            if failed is not None:
                e = ac.AgentConnectError(failed)
                e.kind = failed  # the binding sets it too
                raise e
            return _unb64(cur.get("gid", WELCOME_GROUP))

        def refresh(group_id: str) -> None:
            cur["calls"].append(["refresh", group_id])
            for identity in (world_me(), cur["owner"]):
                store._db.execute(
                    "INSERT OR IGNORE INTO members (group_id, identity, display_name, role, "
                    "verified, instances) VALUES (?, ?, NULL, 'member', 0, '[]')",
                    (group_id, identity),
                )

        def world_me() -> str:
            return str(engine.me)

        emitted: list[str] = []

        async def emit(group_id: Any, kind: str, *, cause: Any = None, **data: Any) -> None:
            cur["calls"].append(["emit", kind, cause, json.loads(json.dumps(data))])
            emitted.append(kind)

        deferred: list[Any] = []

        async def apply(path: str, body: Any) -> Any:
            # What the body raised is told, and what it defers runs, once
            # its transaction committed.
            deferred.clear()
            emitted.clear()
            with store.tx():
                result = await body()
            if emitted:
                cur["calls"].append(["notify", list(emitted)])
            for action in deferred:
                action()
            return result

        async def ack(msg_id: str) -> None:
            cur["calls"].append(["ack", msg_id])

        async def send_capabilities(group_id: str) -> None:
            cur["calls"].append(["send_capabilities", group_id])

        async def send_card(group_id: str, to: list[str]) -> None:
            cur["calls"].append(["send_card", group_id, to])

        def journal_consume(key: str) -> None:
            cur["calls"].append(["journal_consume", key])

        engine.client.create_knock = create_knock
        engine.client.join_knock = join_knock
        engine.client.meta = lambda gid: json.dumps(WELCOME_META)
        engine.client.epoch = lambda gid: 1
        engine.client.journal_consume = journal_consume
        engine.client.journal_pending = lambda: [
            {"context": canonical({"knock_id": k})} for k in cur.get("journalled", [])
        ]
        engine.config.default_adapter = APPROVE_CONFIG["default_adapter"]
        engine.store = store
        engine.emit = emit
        engine._apply = apply
        engine._ack = ack
        engine._refresh = refresh
        engine._defer = deferred.append
        engine.send_capabilities = send_capabilities
        engine._send_card = send_card
        engine._causing = lambda key: contextlib.nullcontext()
        for name in ("on_welcome", "_join_failed", "finish_welcome", "lapse_due"):
            setattr(s, name, types.MethodType(getattr(knocks.KnockService, name), s))
        return s


def _welcome_tables(store: Any) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored

    def rows(sql: str) -> list[list[Any]]:
        return [[_cell(v) for v in row] for row in db.execute(sql)]

    return _send_tables(store) | {
        "groups": rows(
            f"SELECT group_id, name, purpose, adapter, status, epoch, hidden FROM groups "  # noqa: S608 - a constant
            f"WHERE group_id != '{FIXTURE_GROUP}' ORDER BY group_id"
        ),
        "members": rows(
            f"SELECT group_id, identity, display_name FROM members "  # noqa: S608 - a constant
            f"WHERE group_id != '{FIXTURE_GROUP}' ORDER BY group_id, identity"
        ),
        "listed_peers": rows("SELECT * FROM listed_peers ORDER BY group_id, identity"),
        "inbox": rows(
            "SELECT sender, msg_id, group_id, state FROM inbox WHERE msg_id LIKE 'w-%' "
            "ORDER BY sender, msg_id"
        ),
    }


def _welcome_step(  # noqa: PLR0913, PLR0917 - the case's world, service, store and clock
    world: _WelcomeWorld,
    s: Any,
    store: Any,
    cur: dict[str, Any],
    step: dict[str, Any],
    clock: list[int],
) -> dict[str, Any]:
    from agentconnect.runtime.engine import TransientError  # noqa: PLC0415

    knocks = knocks_module()
    real = knocks.ac.PendingKnock
    try:
        setattr(knocks.ac, "PendingKnock", _ScriptedPending)  # noqa: B010 - the scripted core
        if step["op"] == "lapse":
            clock[0] = step.get("at", PLAN_NOW)
            cur.clear()
            cur.update({"calls": [], "owner": world.owner.id} | step)
            out = dict(step)
            out["result"] = asyncio.run(s.lapse_due())
            out["calls"] = cur["calls"]
            out["tables"] = _welcome_tables(store)
            return out
        if step["op"] not in ("welcome", "finish"):
            return _send_step(world, s, store, cur, step, clock) | {
                "tables": _welcome_tables(store)
            }
        clock[0] = step.get("at", PLAN_NOW)
        cur.clear()
        cur.update({"calls": [], "owner": world.owner.id} | step)
        out: dict[str, Any] = dict(step)
        env = {
            "t": "deliver",
            "v": 0,
            "kind": "welcome",
            "sender": step.get("sender", "mb-owner"),
            "msg_id": step["msg_id"],
            "ct": "d2VsY29tZQ",
        }
        try:
            if step["op"] == "welcome":
                out["result"] = asyncio.run(s.on_welcome(env, step["wrapped"].encode()))
            else:
                out["result"] = asyncio.run(
                    s.finish_welcome(env, step["knock_id"], _unb64(step["gid"]))
                )
        except TransientError as e:
            out["error"] = {"transient": e.reason}
        out["calls"] = cur["calls"]
        out["tables"] = _welcome_tables(store)
        return out
    finally:
        setattr(knocks.ac, "PendingKnock", real)  # noqa: B010 - put back as found


def _welcome_cases(world: _WelcomeWorld) -> list[dict[str, Any]]:
    now = PLAN_NOW
    ref = f"{PLAN_DIRECTORY}/a/{PLAN_NAME}"
    knock = {"op": "knock", "ref": ref, "served": "plain"}
    first = _b64(bytes([0x51]) * 16)

    def welcome(n: int, **over: Any) -> dict[str, Any]:
        return {
            "op": "welcome",
            "msg_id": f"w-{n}",
            "wrapped": f"welcome-{first}",
            "at": now + 10,
        } | over

    return [
        # Joined: the knock's group, its listing's owner named as listed.
        {"name": "joined", "steps": [knock, welcome(1), {"op": "knocks"}]},
        # A Welcome for no knock of this runtime's, one past its deadline,
        # one that opens under no knock's secret.
        {"name": "no_knock", "steps": [welcome(1)]},
        {"name": "past_deadline", "steps": [knock, welcome(1, at=now + 3_901)]},
        {"name": "not_ours", "steps": [knock, welcome(1, wrapped="welcome-else")]},
        # The core refuses it: another group than the knock's (or one this
        # daemon knows): the relay misbehaves, the knock fails; one it
        # consumed already; one that lapsed; one not now.
        {"name": "mismatch", "steps": [knock, welcome(1, join="welcome_mismatch")]},
        {"name": "known_group", "steps": [knock, welcome(1, join="group_id_in_use")]},
        {"name": "duplicate", "steps": [knock, welcome(1, join="duplicate")]},
        {"name": "expired", "steps": [knock, welcome(1, join="expired")]},
        {"name": "transient", "steps": [knock, welcome(1, join="transient")]},
        # A journalled join finished again (the replay after a crash): its
        # inbox row is there, so it is consumed and acked, not applied again.
        {
            "name": "finished_again",
            "steps": [
                knock,
                welcome(1),
                {"op": "finish", "msg_id": "w-1", "knock_id": first, "gid": WELCOME_GROUP},
            ],
        },
        # No Welcome by its deadline: the knock lapses (queued or sent),
        # not a second before; one whose join the core journalled is the
        # journal's replay's to finish.
        {
            "name": "lapsed",
            "steps": [
                knock,
                {"op": "lapse", "at": now + 3_899},
                {"op": "lapse", "at": now + 3_900},
                {"op": "lapse", "at": now + 3_901},
                {"op": "knocks", "at": now + 3_902},
            ],
        },
        {
            "name": "lapsed_after_sent",
            "steps": [
                knock,
                {"op": "send", "seq": 3, "at": now + 1},
                {"op": "lapse", "at": now + 3_900},
            ],
        },
        {
            "name": "journalled_not_lapsed",
            "steps": [knock, {"op": "lapse", "at": now + 3_900, "journalled": [first]}],
        },
        # The owner withdrew the listing since, and this runtime was told
        # so: the Welcome is still the knock's answer, joined as any.
        {
            "name": "listing_withdrawn",
            "steps": [
                knock,
                {"op": "inspect", "ref": ref, "served": ["listing_withdrawn", 410, ""]},
                welcome(1),
            ],
        },
    ]


def knock_welcome_vectors() -> dict[str, Any]:
    """The knocker's Welcome (``KnockService``: ``on_welcome``,
    ``_join_failed`` and ``finish_welcome``), case by case on a copy of the
    data-directory fixture."""
    world = _WelcomeWorld()
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    real = knocks_module().DirectoryClient
    try:
        out = _welcome_case_steps(world, key)
    finally:
        setattr(knocks_module(), "DirectoryClient", real)  # noqa: B010 - put back as found
    return _send_vectors_out(world, out) | {
        "welcome": {"group": WELCOME_GROUP, "meta": WELCOME_META, "owner": world.owner.id},
    }


def _welcome_case_steps(world: _WelcomeWorld, key: bytes) -> list[dict[str, Any]]:
    from agentconnect.store import Store  # noqa: PLC0415

    out = []
    for case in _welcome_cases(world):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                clock = [PLAN_NOW]
                cur: dict[str, Any] = {"calls": []}
                s = world.welcome_service(store, cur, clock)
                steps = [_welcome_step(world, s, store, cur, step, clock) for step in case["steps"]]
            finally:
                store.close()
        out.append({"name": case["name"], "steps": steps})
    return out


def knocks_module() -> Any:
    from agentconnect.runtime import knocks  # noqa: PLC0415

    return knocks


def _claim_ok(domain: str) -> str | None:
    try:
        knocks_module()._check_claim(domain)
    except ApiError as e:
        return str(e)
    return None


def owner_domain_vectors() -> dict[str, Any]:
    """``OwnerDomainChecks``' verdicts and history, and the store's
    owner-domain calls, on a copy of the data-directory fixture."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 7)  # noqa: S311 - test vectors, not secrets
    files, listings = _owner_files()
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        # The checks these vectors call use the store only; nothing is fetched.
        engine = cast("Engine", types.SimpleNamespace(store=store))
        checks = OwnerDomainChecks(engine, OwnerFileFetcher())
        steps = _domain_edges(checks, store, files[0], listings)
        now = START + 30 * 86_400
        try:
            for i in range(400):
                now += rng.choice([0, 0, 0, 10, 30, 120, 301, 3600, FAILURE_GRACE_SECS])
                step = _domain_op(rng, checks, store, now, files, listings)
                if i % 25 == 24:
                    step["tables"] = _domain_tables(store)
                steps.append(step)
            steps += _domain_negatives(checks, store, listings, now + 86_400)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _domain_tables(store)})
        finally:
            store.close()
    return {
        "limits": {
            "check_ttl_secs": CHECK_TTL_SECS,
            "recheck_secs": RECHECK_SECS,
            "failure_grace_secs": FAILURE_GRACE_SECS,
            "max_fetches": MAX_FETCHES,
            "failure_notice_secs": FAILURE_NOTICE_SECS,
        },
        "steps": steps,
    }


# -- the owner's listing: what each step makes of it ----------------------------

PLAN_NOW = DRAFT_NOW + 5 * 86_400
PLAN_DIRECTORY = DRAFT_DIRECTORY
PLAN_NAME = "planner"


class _PlanStore:
    """A stand-in store: the listing rows and doors a case starts from, and
    every write the manager makes to them."""

    def __init__(self, rows: list[dict[str, Any]], doors: list[dict[str, Any]]) -> None:
        self.rows, self.door_rows = rows, doors
        self.writes: list[Any] = []

    def listings(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.rows]

    def listing(self, host: str, name: str) -> dict[str, Any] | None:
        return next(
            (dict(r) for r in self.rows if (r["directory"], r["name"]) == (host, name)), None
        )

    def doors(self, host: str | None = None, name: str | None = None) -> list[dict[str, Any]]:
        return [
            dict(d)
            for d in sorted(self.door_rows, key=lambda d: (d["created_at"], d["door_id"]))
            if host in (None, d["directory"]) and name in (None, d["name"])
        ]

    def tx(self) -> contextlib.AbstractContextManager[None]:
        return contextlib.nullcontext()

    # A request to withdraw, stored and taken: not a write to the listing.
    def kv_set(self, key: str, value: str) -> None:
        pass

    def kv_delete(self, key: str) -> None:
        pass

    def update_listing(self, host: str, name: str, **fields: Any) -> None:
        self.writes.append(["listing", host, name, {k: _cell(v) for k, v in fields.items()}])

    def update_door(self, door_id: str, **fields: Any) -> None:
        self.writes.append(["door", door_id, fields["state"]])

    def delete_door(self, door_id: str) -> None:
        self.writes.append(["delete_door", door_id])

    def drop_door_secret(self, door_id: str, state: str) -> None:
        self.writes.append(["drop_door_secret", door_id, state])


class _PlanWorld:
    """Real signed listings and tokens from seeds, and a stand-in manager
    around the real ``ListingManager`` methods."""

    def __init__(self) -> None:
        self.drafts = _DraftWorld()
        self.identity = self.drafts.identity
        self.rng = random.Random(SEED + 8)  # noqa: S311 - test vectors, not secrets

    def door(self, expires_at: int) -> Any:
        return ac.Door._derive_for_testing(
            self.rng.randbytes(16), self.rng.randbytes(32), expires_at
        )

    def signed(self, *, seq: int, issued_at: int, door: Any, owner_domain: str | None) -> Any:
        token = (
            self.drafts.token(owner_domain=owner_domain)
            if owner_domain is not None
            else self.drafts.token()
        )
        content = ac.canonical_listing_content(canonical(CARD))
        return ac.sign_listing_content(
            content,
            self.identity,
            directory=PLAN_DIRECTORY,
            relay=DRAFT_RELAY,
            seq=seq,
            issued_at=issued_at,
            token_json=canonical(token),
            door=door,
            owner_domain=owner_domain,
        ), token

    def row(self, **over: Any) -> dict[str, Any]:
        token = self.drafts.token()
        row: dict[str, Any] = {
            "directory": PLAN_DIRECTORY,
            "name": PLAN_NAME,
            "state": "published",
            "content": ac.canonical_listing_content(canonical(CARD)).decode(),
            "token": canonical(token).decode(),
            "token_expires_at": int(token["expires_at"]),
            "owner_domain": None,
            "seq": 0,
            "max_signed_seq": 0,
            "published": None,
            "published_sha256": None,
            "published_at": None,
            "pending": None,
            "pending_door": None,
            "owner_state": None,
            "next_renewal_at": None,
            "retry_at": None,
            "attempts": 0,
            "failing_since": None,
            "stale_since": None,
            "last_error": None,
            "token_warned": 0,
            "restore_state": None,
            "restore_renewal_at": None,
            "created_at": PLAN_NOW - 86_400,
            "updated_at": PLAN_NOW - 3600,
        }
        return row | over

    def manager(
        self, store: _PlanStore, events: list[Any], close: dict[str, str] | None = None
    ) -> Any:
        """The manager, its writes going to ``store`` and its events to
        ``events``; the relay closes each door or answers ``close[door_id]``."""
        config = self.drafts.manager._engine.config

        async def close_door(door_id: str) -> None:
            code = (close or {}).get(door_id)
            if code is not None:
                raise RelayError(code, "no")

        async def commit(effects: Any, raised: list[Any]) -> None:
            effects()
            events.extend([kind, cause, json.dumps(data)] for kind, cause, data in raised)

        engine = types.SimpleNamespace(
            config=config,
            me=self.identity.id,
            identity=self.identity,
            rest=types.SimpleNamespace(close_door=close_door),
        )
        m = types.SimpleNamespace(
            _engine=engine,
            _store=store,
            _now=lambda: PLAN_NOW,
            _close_retry={},
            _doors={},
            _commit=commit,
        )
        for name in (
            "_refresh", "_retry_later", "_restored", "_restore", "_stop_renewing",
            "_current_expiry", "_published", "_expire", "_closing", "_close_door",
            "_token_warning", "_door_checks", "_key_still_pinned", "_withdrawable",
            "status", "_next_due", "_close_due", "_latest",
        ):  # fmt: skip
            setattr(m, name, types.MethodType(getattr(ListingManager, name), m))
        return m


def _door_row(door_id: str, state: str, expires_at: int, created_at: int) -> dict[str, Any]:
    return {
        "door_id": door_id,
        "directory": PLAN_DIRECTORY,
        "name": PLAN_NAME,
        "expires_at": expires_at,
        "created_at": created_at,
        "state": state,
    }


def _run_plan(
    w: _PlanWorld, rows: list[dict[str, Any]], doors: list[dict[str, Any]], call: Any
) -> dict[str, Any]:
    store = _PlanStore(rows, doors)
    events: list[Any] = []
    m = w.manager(store, events)
    result = call(m)
    if asyncio.iscoroutine(result):
        result = asyncio.run(result)
    return {"writes": store.writes, "events": events, "result": result}


def _rows_json(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: _cell(v) for k, v in r.items()} for r in rows]


def plan_cases(w: _PlanWorld) -> dict[str, list[dict[str, Any]]]:  # noqa: PLR0912, PLR0915 - one block per step
    rng = random.Random(SEED + 9)  # noqa: S311 - test vectors, not secrets
    now = PLAN_NOW
    current = _door_row("door-current", "current", now + 3 * 86_400, now - 86_400)
    retiring = _door_row("door-old", "current", now + 86_400, now - 4 * 86_400)
    out: dict[str, list[dict[str, Any]]] = {}

    cases = []
    for _ in range(40):
        row = w.row(
            state=rng.choice(["publishing", "published", "stale", "withdrawing", "refused"]),
            attempts=rng.choice([0, 1, 5, 16, 20]),
            failing_since=rng.choice(
                [None, now, now - 3599, now - 3600, now - 7 * 86_400 + 1, now - 7 * 86_400]
            ),
            stale_since=rng.choice([None, now - 7200]),
        )
        doors = rng.choice([[], [current], [retiring, current]])
        code, report = rng.choice(["timeout", "conflict", "stale_ts"]), rng.random() < 0.3
        got = _run_plan(
            w, [row], doors, lambda m, r=row, c=code, p=report: m._retry_later(r, c, report=p)
        )
        cases.append(
            {"row": _rows_json([row])[0], "doors": doors, "code": code, "report": report} | got
        )
    # A withdrawal failing an hour, to the second, and a second less.
    for failing in (3599, 3600):
        row = w.row(state="withdrawing", attempts=1, failing_since=now - failing)
        got = _run_plan(w, [row], [], lambda m, r=row: m._retry_later(r, "timeout"))
        cases.append(
            {"row": _rows_json([row])[0], "doors": [], "code": "timeout", "report": False} | got
        )
    out["retry_later"] = cases

    door = w.door(now + 4 * 86_400)
    published, _ = w.signed(
        seq=now - 86_400, issued_at=now - 86_400, door=door, owner_domain="example.com"
    )
    cases = []
    for i, restore_state in enumerate(
        [None, "published", "stale", "withdrawn", "refused", "expired"]
    ):
        for with_published in (False, True):
            for renewal in (None, now + 3600) if i < 2 else (now + 3600,):
                row = w.row(
                    state="publishing",
                    restore_state=restore_state,
                    restore_renewal_at=renewal,
                    published=published.bytes if with_published else None,
                    pending=b"pending",
                    pending_door="door-x",
                    attempts=3,
                    failing_since=now - 60,
                )
                got = _run_plan(w, [row], [], lambda m, r=row: m._restore(r, "bad_listing"))
                cases.append({"row": _rows_json([row])[0], "code": "bad_listing"} | got)
    out["restore"] = cases

    cases = []
    for stale_since in (None, now - 7200):
        for doors in ([], [current], [retiring, current]):
            row = w.row(state="published", stale_since=stale_since)
            got = _run_plan(w, [row], doors, lambda m, r=row: m._stop_renewing(r, "token_revoked"))
            cases.append(
                {"row": _rows_json([row])[0], "doors": doors, "code": "token_revoked"} | got
            )
    out["stop_renewing"] = cases

    cases = []
    # Each pairing of state and owner domain once, with the directory's
    # answers in turn: none, a known owner state, an unknown one, no state.
    answers = iter([{}, {"owner_state": "verified"}, {"owner_state": "Odd"}, {"seq": 1}] * 2)
    for state in ("publishing", "published", "stale"):
        for owner in (None, "example.com"):
            fresh_door = w.door(now + 4 * 86_400)
            signed, _ = w.signed(seq=now, issued_at=now - 10, door=fresh_door, owner_domain=owner)
            pending = _door_row("door-new", "registered", now + 4 * 86_400, now - 10)
            for answer in (next(answers),):
                row = w.row(
                    state=state, pending=signed.bytes, pending_door="door-new",
                    owner_state="checking", stale_since=now - 1, last_error="x",
                    restore_state="published", attempts=2,
                )  # fmt: skip
                # A door that isn't current doesn't retire.
                waiting = _door_row("door-wait", "registering", now + 86_400, now - 20)
                doors = [retiring, current, waiting, pending]
                got = _run_plan(
                    w, [row], doors, lambda m, r=row, d=pending, a=answer: m._published(r, d, a)
                )
                cases.append(
                    {"row": _rows_json([row])[0], "door": pending, "doors": doors, "answer": answer}
                    | got
                )
    out["published"] = cases

    cases = []
    for state in ("publishing", "published", "stale"):
        row = w.row(state=state, pending=b"p", restore_state="published")
        got = _run_plan(w, [row], [], lambda m, r=row: m._expire(r))
        cases.append({"row": _rows_json([row])[0]} | got)
    out["expire"] = cases

    cases = []
    window = 14 * 86_400
    for warned in (0, 1):
        for expires in (now + window + 1, now + window, now + window - 1, now):
            row = w.row(token_warned=warned, token_expires_at=expires)
            got = _run_plan(w, [row], [], lambda m, r=row: m._token_warning(r, PLAN_NOW))
            cases.append({"row": _rows_json([row])[0]} | got)
    out["token_warning"] = cases

    cases = []
    for state in ("publishing", "published", "stale"):
        for stale_since in (None, now - 600):
            for expires in (None, now - 1, now, now + 1, now + 86_399, now + 86_400):
                doors = (
                    []
                    if expires is None
                    else [retiring, _door_row("d-last", "current", expires, now - 100)]
                )
                row = w.row(state=state, stale_since=stale_since)
                got = _run_plan(w, [row], doors, lambda m, r=row: m._door_checks(r))
                cases.append({"row": _rows_json([row])[0], "doors": doors} | got)
    out["door_checks"] = cases

    pinned_key = _b64(hashlib.sha256(w.drafts.key.public_key).digest()[:16])
    cases = []
    for directory in (PLAN_DIRECTORY, "DIRECTORY.example.org", "nowhere.example.org"):
        for token in (
            json.dumps({"key_id": pinned_key}),
            json.dumps({"key_id": "AAAAAAAAAAAAAAAAAAAAAA"}),
            json.dumps({"key_id": 5}),
            json.dumps({}),
            json.dumps(["key_id"]),
            "not json",
        ):
            row = w.row(directory=directory, token=token)
            got = _run_plan(w, [row], [], lambda m, r=row: m._key_still_pinned(r))
            cases.append({"row": _rows_json([row])[0]} | got)
    out["key_still_pinned"] = cases
    out["withdraw_target"] = _withdraw_target_cases(w)
    out["withdrawn"] = _withdrawn_cases(w)
    out["status"] = _status_cases(w)
    out["next_due"] = _next_due_cases(w)
    return out


def _with_withdraw(w: _PlanWorld, store: _PlanStore, events: list[Any]) -> tuple[Any, list[Any]]:
    """The manager with ``withdraw`` bound and its round stubbed: what the
    round was given is recorded, and nothing is sent."""
    m = w.manager(store, events)
    picked: list[Any] = []

    async def round_(row: dict[str, Any], **_: Any) -> dict[str, Any]:
        picked.append([row["directory"], row["name"], row["state"]])
        return {}

    m._withdraw_round = round_
    m._lock = asyncio.Lock()
    m._wake = asyncio.Event()
    m._withdrawals = 0
    for name in (
        "withdraw", "_withdraw_now", "_withdrawing", "request_withdrawal", "withdrawal_asked"
    ):  # fmt: skip
        setattr(m, name, types.MethodType(getattr(ListingManager, name), m))
    return m, picked


def _withdraw_target_cases(w: _PlanWorld) -> list[dict[str, Any]]:
    """``withdraw``'s checks: who may force, what can be withdrawn, and the
    row a withdrawal starts from."""
    other = "other.example.org"
    sets = [
        [],
        [w.row(state="refused", max_signed_seq=0)],
        [w.row(state="refused", max_signed_seq=4)],
        [w.row(state="published")],
        [w.row(state="withdrawn"), w.row(directory=other, state="published")],
        [w.row(state="withdrawing", attempts=2)],
        [w.row(state="withdraw_failed")],
        [w.row(state="expired")],
        [w.row(state="withdrawn_locally")],
    ]
    cases = []
    for rows in sets:
        for force, human in ((False, False), (True, False), (True, True), (False, True)):
            store, events = _PlanStore(rows, []), []
            m, picked = _with_withdraw(w, store, events)
            case: dict[str, Any] = {"rows": _rows_json(rows), "force": force, "human": human}
            try:
                asyncio.run(m.withdraw(force=force, human=human))
                case |= {"picked": picked[0], "writes": store.writes}
            except ApiError as e:
                case["error"] = {"status": e.status, "code": e.code, "message": str(e)}
            cases.append(case)
    return cases


def _withdrawn_cases(w: _PlanWorld) -> list[dict[str, Any]]:
    """``_withdraw_round`` to its end: the doors closed (or not), the
    withdrawal sent (or forced, or nothing signed), and the directory's
    answer, which either ends it or leaves it to a retry."""
    now = PLAN_NOW
    cases = []
    for seq in (0, 5):
        for force in (False, True):
            for outcome in (None, "not_found", "wrong_identity", "stale_ts", "timeout"):
                for close in (None, "auth_failed"):
                    if (seq == 0 or force) and outcome is not None:
                        continue  # nothing is sent
                    doors = [_door_row("d1", "current", now + 86_400, now - 600)]
                    row = w.row(state="withdrawing", max_signed_seq=seq, attempts=1)
                    store, events = _PlanStore([row], doors), []
                    m = w.manager(store, events, close={"d1": close} if close else None)

                    async def send(_row: dict[str, Any], o: str | None = outcome) -> int:
                        if o is not None:
                            raise DirectoryError(o, 503 if o == "timeout" else 400)
                        return 7

                    m._send_withdrawal = send
                    m._engine.failpoints = types.SimpleNamespace(hit=lambda _: None)
                    m._withdraw_round = types.MethodType(ListingManager._withdraw_round, m)
                    answer = asyncio.run(m._withdraw_round(dict(row), force=force, now=True))
                    cases.append(
                        {
                            "row": _rows_json([row])[0],
                            "doors": doors,
                            "force": force,
                            "outcome": outcome,
                            "close": close,
                            "writes": store.writes,
                            "events": events,
                            "result": answer,
                        }
                    )
    return cases


def _status_cases(w: _PlanWorld) -> list[dict[str, Any]]:
    """``status``: the listing it shows (the one held, else the latest), its
    current door, its last error and whether it is retrying."""
    now, other = PLAN_NOW, "other.example.org"
    doors = [
        _door_row("d-old", "retiring", now + 3600, now - 9000),
        _door_row("d-gone", "retiring", now, now - 8000),
        _door_row("d-now", "current", now + 86_399, now - 100),
        _door_row("d-wait", "registered", now + 9 * 86_400, now - 10),
    ]
    sets: list[tuple[list[dict[str, Any]], list[dict[str, Any]]]] = [
        ([], []),
        ([w.row(state="published", seq=9, published_at=now - 50)], doors),
        ([w.row(state="published")], doors[:2]),
        (
            [
                w.row(directory=other, state="withdrawn", last_error='{"code": "x", "at": 1}'),
                w.row(
                    state="publishing",
                    failing_since=now - 30,
                    last_error='{"code": "timeout", "at": 3}',
                ),
            ],
            doors,
        ),
        ([w.row(state="withdrawing", failing_since=now - 30, last_error="")], []),
        ([w.row(state="withdrawing", failing_since=now - 30)], []),
        (
            [
                w.row(
                    state="refused",
                    last_error='{"code": "bad_card", "at": 2}',
                    owner_domain="example.com",
                )
            ],
            [],
        ),
        ([w.row(state="stale", owner_state="verified", next_renewal_at=now + 60)], doors[2:3]),
        ([w.row(state="published")], [_door_row("d-day", "current", now + 86_400, now - 1)]),
    ]
    cases = []
    for rows, ds in sets:
        got = _run_plan(w, rows, ds, lambda m: m.status())
        cases.append({"rows": _rows_json(rows), "doors": ds, "result": got["result"]})
    return cases


def _next_due_cases(w: _PlanWorld) -> list[dict[str, Any]]:
    """``_next_due`` over doors in every state (a closing door with and
    without a close retry) and listings in every state."""
    rng = random.Random(SEED + 10)  # noqa: S311 - test vectors, not secrets
    now = PLAN_NOW
    states = ["publishing", "published", "stale", "withdrawing", "withdrawn", "refused", "expired"]
    cases = []
    # Each bound at its edge: a current door's warning or expiry falling on
    # now (not counted), and a publish with no renewal time (due at once).
    edges = [
        ([_door_row("e1", "current", now + 86_400, now)], []),
        ([_door_row("e2", "current", now, now)], []),
        ([], [w.row(state="publishing", next_renewal_at=None, retry_at=None)]),
        ([], [w.row(state="publishing", next_renewal_at=None, retry_at=now + 30)]),
        # A withdrawal's retry_at of 0 is none, as the Python's `or` reads it.
        ([], [w.row(state="withdrawing", retry_at=0)]),
    ]
    for doors, rows in edges:
        store, events = _PlanStore(rows, doors), []
        due = w.manager(store, events)._next_due()
        cases.append(
            {
                "rows": _rows_json(rows),
                "doors": doors,
                "close_retry": {},
                "result": None if due is None else int(due),
            }
        )
    for i in range(30):
        doors = [
            _door_row(
                f"d{j}",
                rng.choice(["registering", "registered", "current", "retiring", "closing"]),
                now + rng.choice([-7200, -1, 0, 1, 3600, 86_399, 86_400, 9 * 86_400]),
                now - j,
            )
            for j in range(rng.randint(0, 4))
        ]
        rows = [
            w.row(
                directory=f"d{j}.example.org",
                state=rng.choice(states),
                token_warned=rng.choice([0, 1]),
                token_expires_at=now + rng.choice([-1, 60, 14 * 86_400, 30 * 86_400]),
                next_renewal_at=rng.choice([None, now - 5, now + 600]),
                retry_at=rng.choice([None, now + 30, now + 9000]),
            )
            for j in range(rng.randint(0, 3) if i else 0)
        ]
        retry = {
            d["door_id"]: [now + rng.choice([-10, 100, 99_999]), 1]
            for d in doors
            if rng.random() < 0.5
        }
        store, events = _PlanStore(rows, doors), []
        m = w.manager(store, events)
        m._close_retry = {k: tuple(v) for k, v in retry.items()}
        due = m._next_due()
        cases.append(
            {
                "rows": _rows_json(rows),
                "doors": doors,
                "close_retry": retry,
                "result": None if due is None else int(due),
            }
        )
    return cases


def plans_vectors() -> dict[str, Any]:
    w = _PlanWorld()
    return {
        "context": {
            "now": PLAN_NOW,
            "seeds": DRAFT_SEEDS,
            "directories": [
                {"host": d.host, "keys": [_b64(k) for k in d.keys]} for d in w.drafts.directories
            ],
        },
        **plan_cases(w),
    }


# -- one round of the owner's listing, with the relay and the directory scripted

ROUND_LIFETIME = 4 * 86_400


class _Script:
    """Each call's answer, in order per method (``None``: it succeeds), and
    every call made."""

    def __init__(self, answers: dict[str, list[Any]], pending: Callable[[], bytes]) -> None:
        self.answers = {k: list(v) for k, v in answers.items()}
        self.pending = pending  # the row's pending bytes, read when asked
        self.calls: list[list[Any]] = []

    def next(self, method: str, call: list[Any]) -> Any:
        self.calls.append([method, *call])
        queue = self.answers.get(method) or []
        return queue.pop(0) if queue else None

    async def create_door(self, door_id: str, expires_at: int) -> None:
        answer = self.next("create_door", [door_id, expires_at])
        if answer is not None and answer[0] == "ts_not_kept":
            # The request's ts couldn't be stored: the store's error, raised
            # before anything reaches the relay.
            raise ac.AgentConnectError(answer[1])
        if answer is not None:
            raise RelayError(answer[0], answer[1])

    async def close_door(self, door_id: str) -> None:
        answer = self.next("close_door", [door_id])
        if answer is not None:
            raise RelayError(answer[0], answer[1])

    async def publish(self, listing: bytes) -> dict[str, Any]:
        answer = self.next("publish", [hashlib.sha256(listing).hexdigest()])
        if isinstance(answer, list):
            raise DirectoryError(answer[0], answer[1], answer[2])
        return answer or {}

    async def fetch_listing(self, name: str) -> bytes:
        answer = self.next("fetch_listing", [name])
        if isinstance(answer, list):
            raise DirectoryError(answer[0], answer[1], answer[2])
        if isinstance(answer, dict):  # a listing signed by the case
            return base64.b64decode(answer["blob"])
        return self.pending() if answer == "pending" else b"another listing"

    async def withdraw(self, withdrawal: bytes) -> dict[str, Any]:
        signed = ac.verify_withdrawal(withdrawal)
        answer = self.next("withdraw", [signed["seq"], signed["ts"]])
        if isinstance(answer, list):
            raise DirectoryError(answer[0], answer[1], answer[2])
        return answer or {}


def _round_manager(  # noqa: PLR0913, PLR0917 - the case's state
    w: _PlanWorld,
    store: Any,
    script: _Script,
    made: list[Any],
    events: list[Any],
    clock: list[int],
) -> Any:
    """The real ``ListingManager`` methods around a stand-in engine: the
    store is real, the relay and the directory are ``script``, a fresh door
    comes from the seeds (``made``), and each event is recorded with its id."""
    drafts, rng = w.drafts, random.Random(SEED + 11)  # noqa: S311 - test vectors, not secrets

    def generate_door(expires_at: int) -> Any:
        door_id, ikm = rng.randbytes(16), rng.randbytes(32)
        made.append([_b64(door_id), _b64(ikm), expires_at])
        return ac.Door._derive_for_testing(door_id, ikm, expires_at)

    async def emit(group_id: str | None, kind: str, *, cause: str, **data: Any) -> None:
        ids = types.SimpleNamespace(_cause=None)
        event_id = Engine._event_id(cast("Engine", ids), group_id, kind, cause, data)
        events.append([kind, json.dumps(data), event_id])

    async def apply(_path: str, body: Callable[[], Awaitable[str]]) -> str:
        with store.tx():
            return await body()

    config = types.SimpleNamespace(
        directories=drafts.directories,
        relay_host=DRAFT_RELAY,
        listing_door_lifetime_secs=ROUND_LIFETIME,
    )
    config.directory = types.MethodType(Config.directory, config)
    engine = types.SimpleNamespace(
        config=config,
        options=types.SimpleNamespace(door_lifetime_secs=None, directory_transport=None),
        me=w.identity.id,
        identity=w.identity,
        client=types.SimpleNamespace(generate_door=generate_door),
        rest=script,
        failpoints=types.SimpleNamespace(hit=lambda _: None),
        emit=emit,
        _apply=apply,
    )
    m = types.SimpleNamespace(
        _engine=engine,
        _store=store,
        _now=lambda: clock[0],
        _doors={},
        _close_retry={},
        _lock=asyncio.Lock(),
        _wake=asyncio.Event(),
        _withdrawals=0,
    )
    for name in (
        "_lifetime", "_refresh", "_door_row", "_load_doors", "_commit", "_pending_door",
        "_new_door", "_drop_door", "_closing", "_close_door", "_free_door_slot", "_register",
        "_sign", "_round", "_door_for", "_registered", "_post", "_landed", "_discard_pending",
        "_refusal", "_key_still_pinned", "_published", "_restored", "_restore",
        "_stop_renewing", "_current_expiry", "_retry_later", "withdraw", "_withdrawable",
        "_withdraw_round", "_send_withdrawal", "_listed_seq", "_close_due", "step",
        "_sweep_doors", "_tend", "_token_warning", "_door_checks", "_expire", "_next_due",
        "publish", "_begin", "_draft", "_single", "_warnings", "_withdraw_now", "_withdrawing",
        "request_withdrawal", "withdrawal_asked", "_take_withdrawals",
    ):  # fmt: skip
        setattr(m, name, types.MethodType(getattr(ListingManager, name), m))

    def client(row: dict[str, Any]) -> Any:
        ListingManager._client(cast("ListingManager", m), row)  # unknown_directory, as it raises it
        return script

    m._client = client
    return m


def _round_case(  # noqa: PLR0912, PLR0915 - one case's state
    w: _PlanWorld, spec: dict[str, Any]
) -> dict[str, Any]:
    """One round, from the row and the doors ``spec`` sets up on a copy of
    the data-directory fixture: the calls made, the tables after, the events,
    the doors kept and their close backoff, and the outcome or the error."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    rng = random.Random(SEED + 12)  # noqa: S311 - test vectors, not secrets
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            row = w.row(**({"state": "publishing"} | spec.get("row", {})))
            if not spec.get("fresh"):
                store.put_listing(row)
            for other in spec.get("others", []):
                store.put_listing(other)
            for i, (state, expires_at, created_at, kept) in enumerate(spec.get("doors", [])):
                door = ac.Door._derive_for_testing(rng.randbytes(16), rng.randbytes(32), expires_at)
                door_id = f"door-{i}" if kept is not True else _b64(door.id)
                store.add_door(
                    door_id=door_id,
                    directory=row["directory"],
                    name=row["name"],
                    secret=b"not a door key" if kept == "unreadable" else door.to_secret_bytes(),
                    expires_at=expires_at,
                    now=created_at,
                )
                if kept:
                    store.update_door(door_id, state=state)
                else:
                    store.drop_door_secret(door_id, state)
                if spec.get("pending_door") == i:
                    store.update_listing(
                        row["directory"], row["name"], pending_door=door_id,
                        pending=spec.get("pending"),
                    )  # fmt: skip
            before = _listing_tables(store)

            def pending() -> bytes:
                fresh = store.listing(row["directory"], row["name"])
                return bytes(fresh["pending"]) if fresh is not None and fresh["pending"] else b""

            script, made, events = _Script(spec.get("script", {}), pending), [], []
            clock = [PLAN_NOW]
            m = _round_manager(w, store, script, made, events, clock)
            m._load_doors()
            op = spec.get("op", "round")
            case: dict[str, Any] = {
                "name": spec["name"],
                "op": op,
                "force": spec.get("force", False),
                "human": spec.get("human", False),
                "times": spec.get("times", []),
                "then_withdraw": spec.get("then_withdraw", False),
                "interactive": spec.get("interactive", False),
                "script": spec.get("script", {}),
                "before": before,
            }
            try:
                fresh = store.listing(row["directory"], row["name"])
                if op == "round":
                    case["outcome"] = asyncio.run(m._round(fresh, interactive=case["interactive"]))
                elif op == "publish":
                    body = case["body"] = spec["body"]
                    if "content_sha256" not in body:
                        body = body | {"content_sha256": m._draft(body).sha256}
                    case["body"] = body
                    case["answer"] = asyncio.run(m.publish(body))
                elif op == "withdraw":
                    case["answer"] = asyncio.run(
                        m.withdraw(force=case["force"], human=case["human"])
                    )
                else:
                    case["dues"] = asyncio.run(_passes(m, clock, case["times"]))
                    if spec.get("then_withdraw"):
                        case["answer"] = asyncio.run(m.withdraw())
            except ApiError as e:
                case["error"] = {"status": e.status, "code": e.code, "message": str(e)}
            except ac.AgentConnectError:
                case["error"] = {"storage": True}
            case |= {
                "doors_made": made,
                "calls": script.calls,
                "after": _listing_tables(store),
                "events": events,
                "kept": sorted(m._doors),
                "close_retry": {k: list(v) for k, v in sorted(m._close_retry.items())},
            }
            return case
        finally:
            store.close()


async def _passes(m: Any, clock: list[int], times: list[int]) -> list[int | None]:
    """The worker's passes, one at each of ``times``: when each says the
    next thing is due."""
    dues: list[int | None] = []
    for t in times:
        clock[0] = t
        due = await m.step()
        dues.append(None if due is None else int(due))
    return dues


def _listed(
    w: _PlanWorld, *, seq: int, identity: Any = None, directory: str = PLAN_DIRECTORY
) -> dict[str, str]:
    """A listing the directory lists, as the script hands it back."""
    who = identity or w.identity
    token = w.drafts.token(identity=who.id, directory=directory)
    listing = ac.sign_listing_content(
        ac.canonical_listing_content(canonical(CARD)),
        who,
        directory=directory,
        relay=DRAFT_RELAY,
        seq=seq,
        issued_at=PLAN_NOW - 60,
        token_json=canonical(token),
        door=None,
        owner_domain=None,
    )
    return {"blob": _b64(listing.bytes)}


def _withdraw_specs(
    w: _PlanWorld, renewal: dict[str, Any], current: Any, retiring: Any, refused: Any
) -> list[dict[str, Any]]:
    """``withdraw``: its checks, the doors closed, and each answer of the
    directory, ``stale_seq`` retried once at most."""
    now, gone = PLAN_NOW, canonical(w.drafts.token(directory="gone.example.org")).decode()
    signed = renewal | {"max_signed_seq": now - 50}
    ours, theirs = _listed(w, seq=now + 100), _listed(w, seq=now + 100, identity=w.drafts.other)
    lower, same = _listed(w, seq=now - 60), _listed(w, seq=now - 50)
    elsewhere = _listed(w, seq=now + 100, directory=OTHER_DIRECTORY)

    def withdraw(name: str, **over: Any) -> dict[str, Any]:
        return {"name": name, "op": "withdraw", "row": signed, "doors": [retiring, current]} | over

    return [
        withdraw("withdraw"),
        withdraw("withdraw_nothing_signed", row={"max_signed_seq": 0}),
        withdraw("withdraw_force_agent", force=True),
        withdraw("withdraw_force", row=signed | {"state": "withdrawing"}, force=True, human=True),
        withdraw("withdraw_force_published", force=True, human=True),
        withdraw("withdraw_none", row=signed | {"state": "withdrawn"}),
        withdraw("withdraw_timeout", script={"withdraw": [refused("timeout", 0)]}),
        withdraw("withdraw_stale_ts", script={"withdraw": [refused("stale_ts", 400)]}),
        withdraw(
            "withdraw_unknown_directory",
            row=signed | {"directory": "gone.example.org", "token": gone},
        ),
        withdraw("withdraw_not_found", script={"withdraw": [refused("not_found", 404)]}),
        withdraw("withdraw_refused", script={"withdraw": [refused("wrong_identity", 403)]}),
        withdraw(
            "withdraw_stale_seq",
            script={"withdraw": [refused("stale_seq", 409)], "fetch_listing": [ours]},
        ),
        withdraw(
            "withdraw_stale_seq_twice",
            script={
                "withdraw": [refused("stale_seq", 409), refused("stale_seq", 409)],
                "fetch_listing": [ours],
            },
        ),
        withdraw(
            "withdraw_stale_seq_theirs",
            script={"withdraw": [refused("stale_seq", 409)], "fetch_listing": [theirs]},
        ),
        # This identity's listing, but for another directory.
        withdraw(
            "withdraw_stale_seq_elsewhere",
            script={"withdraw": [refused("stale_seq", 409)], "fetch_listing": [elsewhere]},
        ),
        withdraw(
            "withdraw_stale_seq_lower",
            script={"withdraw": [refused("stale_seq", 409)], "fetch_listing": [lower]},
        ),
        withdraw(
            "withdraw_stale_seq_unlisted",
            script={"withdraw": [refused("stale_seq", 409)], "fetch_listing": ["other"]},
        ),
        withdraw("withdraw_close_fails", script={"close_door": [["auth_failed", ""]]}),
        withdraw(
            "withdraw_stale_seq_same",
            script={"withdraw": [refused("stale_seq", 409)], "fetch_listing": [same]},
        ),
    ]


def _publish_specs(
    w: _PlanWorld, renewal: dict[str, Any], current: Any, refused: Any
) -> list[dict[str, Any]]:
    """The human's ``publish``: a first publish, a republish over a listing
    published (and over a retry), the directory's answers, and the checks
    before anything is registered: what the human approved, and one listing
    per runtime."""
    now = PLAN_NOW
    body = {"directory": PLAN_DIRECTORY, "card": CARD, "token": w.drafts.token()}
    retrying = {"state": "publishing", "restore_state": "published", "attempts": 2}

    def publish(name: str, **over: Any) -> dict[str, Any]:
        return {"name": name, "op": "publish", "body": body, "doors": []} | over

    other = w.row(directory=OTHER_DIRECTORY, state="published")
    return [
        publish("publish_first", fresh=True),
        publish("publish_over_published", row=renewal, doors=[current]),
        # Refused: what a republish goes back to (the state and renewal time
        # before it, or before the retry it replaced).
        publish(
            "publish_over_published_refused",
            row=renewal | {"next_renewal_at": now + 600},
            doors=[current],
            script={"publish": [refused("bad_card", 400)]},
        ),
        publish(
            "publish_over_retry_refused",
            row=retrying | {"restore_renewal_at": now + 900, "next_renewal_at": now + 5},
            script={"publish": [refused("bad_card", 400)]},
        ),
        # The same token keeps its warning; the clock behind the last
        # signature still signs a higher seq.
        publish(
            "publish_same_token",
            row=renewal | {"token": canonical(body["token"]).decode(), "token_warned": 1},
            doors=[current],
        ),
        publish("publish_new_token", row=renewal | {"token_warned": 1}, doors=[current]),
        publish(
            "publish_clock_behind",
            row=renewal | {"max_signed_seq": now + 100},
            doors=[current],
        ),
        publish(
            "publish_over_retry",
            row=retrying,
            doors=[("registered", now + 3 * 86_400, now - 100, True)],
        ),
        publish("publish_retrying", fresh=True, script={"publish": [refused("timeout", 0)]}),
        publish(
            "publish_refused",
            fresh=True,
            script={"publish": [refused("name_held", 409, "taken")]},
        ),
        publish("publish_changed", fresh=True, body=body | {"content_sha256": "0" * 64}),
        publish("publish_no_sha", fresh=True, body=body | {"content_sha256": 7}),
        publish("publish_bad_draft", fresh=True, body=body | {"directory": 5}),
        publish("publish_second_listing", fresh=True, others=[other]),
    ]


def _step_specs(
    w: _PlanWorld, renewal: dict[str, Any], current: Any, retiring: Any
) -> list[dict[str, Any]]:
    """The worker's passes: what each one does when, and when it says the
    next thing is due."""
    now, day = PLAN_NOW, 86_400
    grace = int(ac.DOOR_GRACE_SECS)

    def step(name: str, times: list[int], **over: Any) -> dict[str, Any]:
        return {
            "name": name,
            "op": "step",
            "times": times,
            "row": renewal,
            "doors": [current],
        } | over

    return [
        step("step_renews", [now]),
        step("step_not_yet", [now - 20, now], row=renewal | {"next_renewal_at": now}),
        step("step_retry_waits", [now, now + 100], row={"retry_at": now + 100}),
        step("step_expires", [now], row=renewal | {"token_expires_at": now}),
        step(
            "step_token_warning",
            [now],
            row=renewal | {"token_expires_at": now + 13 * day, "next_renewal_at": now + 60},
        ),
        step(
            "step_door_expired",
            [now],
            row=renewal | {"next_renewal_at": now + 60},
            doors=[("current", now, now - day, True)],
        ),
        step(
            "step_door_expiring",
            [now],
            row={"retry_at": now + 600},
            doors=[("current", now + 3600, now - day, True)],
        ),
        step(
            "step_sweep",
            [now, now + 300, now + 900],
            row=renewal | {"next_renewal_at": now + 9 * day},
            doors=[
                current,
                ("closing", now + day, now - day, False),
                ("closing", now, now - day, False),
                ("closing", now + 200, now - day, False),
                ("retiring", now - grace, now - 5 * day, True),
                ("retiring", now - grace + 1, now - 5 * day, True),
            ],
            script={"close_door": [["auth_failed", ""]] * 3},
        ),
        step(
            "step_withdrawing",
            [now, now + 30, now + 60],
            row=renewal | {"state": "withdrawing", "max_signed_seq": now - 50},
            doors=[current],
            script={
                "close_door": [["auth_failed", ""]],
                "withdraw": [["timeout", 0, ""]],
            },
        ),
        step("step_refused", [now], row=renewal | {"state": "refused"}),
        step(
            "step_then_withdraw",
            [now],
            row=renewal | {"next_renewal_at": now + 9 * day},
            doors=[current, ("closing", now + day, now - day, False)],
            script={"close_door": [["auth_failed", ""]]},
            then_withdraw=True,
        ),
        step("step_publishing", [now], row={"next_renewal_at": None}, doors=[]),
    ]


def round_vectors() -> dict[str, Any]:
    w = _PlanWorld()
    now, day = PLAN_NOW, 86_400
    door = w.door(now + 3 * day)
    published, _ = w.signed(seq=now - day, issued_at=now - day, door=door, owner_domain=None)
    renewal = {
        "state": "published",
        "published": published.bytes,
        "seq": now - day,
        "max_signed_seq": now - day,
        "next_renewal_at": now - 10,
        "owner_state": "verified",
    }
    current = ("current", now + 3 * day, now - day, True)
    retiring = ("retiring", now + day, now - 3 * day, True)

    def bad(code: str, detail: str = "") -> list[str]:
        return [code, detail]

    def refused(code: str, status: int = 400, detail: str = "") -> list[Any]:
        return [code, status, detail]

    unpinned = canonical(w.drafts.token(key=w.drafts.stranger)).decode()
    later, _ = w.signed(seq=now + 100, issued_at=now + 50, door=door, owner_domain=None)
    ahead = renewal | {"published": later.bytes, "seq": now + 100, "max_signed_seq": now + 100}
    gone = canonical(w.drafts.token(directory="gone.example.org")).decode()
    specs: list[dict[str, Any]] = [
        {"name": "publish", "interactive": True},
        {"name": "publish_worker"},
        {"name": "publish_owner_state", "script": {"publish": [{"owner_state": "verified"}]}},
        {
            "name": "already_registered",
            "script": {"create_door": [bad("bad_request", "door already exists")]},
        },
        {
            "name": "shortened",
            "script": {"create_door": [bad("bad_request", "expires_at too far")]},
        },
        {
            "name": "shortened_twice",
            "interactive": True,
            "script": {"create_door": [bad("bad_request", "expires_at too far")] * 2},
        },
        {
            "name": "shortened_twice_worker",
            "script": {"create_door": [bad("bad_request", "expires_at too far")] * 2},
        },
        {
            "name": "quota_frees_unused",
            "doors": [
                ("registered", now + day, now - 100, False),
                ("closing", now + day, now - 50, False),
            ],
            "script": {
                "create_door": [["quota_exceeded", ""]],
                "close_door": [None, ["auth_failed", ""]],
            },
        },
        {
            "name": "quota_frees_oldest_retiring",
            "row": renewal,
            # The oldest by expiry, not by creation, goes.
            "doors": [("retiring", now + 2 * day, now - 4 * day, True), retiring, current],
            "script": {"create_door": [["quota_exceeded", ""]]},
        },
        {
            "name": "quota_twice",
            "interactive": True,
            "script": {"create_door": [["quota_exceeded", ""], ["quota_exceeded", ""]]},
        },
        {
            "name": "relay_down",
            "interactive": True,
            "script": {"create_door": [["internal", "x"]]},
        },
        {
            "name": "relay_unreachable",
            "interactive": True,
            "script": {"create_door": [["relay_unreachable", "link down"]]},
        },
        {
            "name": "unreadable_key",
            "doors": [("registered", now + 3 * day, now - 100, "unreadable")],
        },
        {"name": "relay_down_worker", "script": {"create_door": [["internal", "x"]]}},
        {"name": "timeout", "interactive": True, "script": {"publish": [refused("timeout", 0)]}},
        {"name": "server_error", "script": {"publish": [refused("internal", 503)]}},
        {
            "name": "unreadable_landed",
            "script": {"publish": [refused("unreadable", 200)], "fetch_listing": ["pending"]},
        },
        {
            "name": "unreadable_not_landed",
            "script": {"publish": [refused("unreadable", 200)], "fetch_listing": ["other"]},
        },
        {
            "name": "unreadable_fetch_fails",
            "script": {
                "publish": [refused("unreadable", 200)],
                "fetch_listing": [refused("timeout", 0)],
            },
        },
        {"name": "blocked", "interactive": True, "script": {"publish": [refused("blocked", 0)]}},
        {"name": "blocked_worker", "script": {"publish": [refused("blocked", 0)]}},
        {
            "name": "name_held",
            "interactive": True,
            "script": {"publish": [refused("name_held", 409, "taken")]},
        },
        {
            "name": "unknown_refusal",
            "interactive": True,
            "script": {"publish": [refused("bad_card", 400, "bad\u0007 card")]},
        },
        {"name": "refused_worker", "script": {"publish": [refused("bad_token", 403)]}},
        {
            "name": "unknown_directory",
            "interactive": True,
            "row": {"directory": "gone.example.org", "token": gone},
        },
        {"name": "renew", "row": renewal, "doors": [retiring, current]},
        {
            "name": "renew_token_revoked",
            "row": renewal,
            "doors": [current],
            "script": {"publish": [refused("token_revoked", 403)]},
        },
        {
            "name": "renew_unknown_key_pinned",
            "row": renewal,
            "doors": [current],
            "script": {"publish": [refused("unknown_key", 403)]},
        },
        {
            "name": "renew_unknown_key_unpinned",
            "row": renewal | {"token": unpinned},
            "doors": [current],
            "script": {"publish": [refused("unknown_key", 403)]},
        },
        {
            "name": "renew_bad_listing",
            "row": renewal,
            "doors": [current],
            "script": {
                "publish": [refused("bad_listing", 400)],
                "close_door": [["door_not_open", ""]],
            },
        },
        {
            "name": "renew_token_ending",
            "row": renewal | {"token_expires_at": now + 7199},
            "doors": [current],
        },
        # The clock behind the last signature: the seq still goes up, and a
        # renewal's issued_at doesn't go back.
        {"name": "clock_behind", "row": {"max_signed_seq": now + 100}},
        {"name": "renew_clock_behind", "row": ahead, "doors": [current]},
        {
            "name": "renew_token_left",
            "row": renewal | {"token_expires_at": now + 7200},
            "doors": [current],
        },
        {
            "name": "pending_registered",
            "row": renewal,
            "doors": [current, ("registered", now + 3 * day, now - 100, True)],
            "pending_door": 1,
        },
        {
            "name": "pending_registering",
            "doors": [("registering", now + 3 * day, now - 100, True)],
            "pending_door": 0,
        },
        {
            "name": "pending_half_life",
            "row": renewal,
            "doors": [current, ("registered", now + 1000, now - 1001, True)],
            "pending_door": 1,
            "script": {"close_door": [["auth_failed", ""]]},
        },
        {
            "name": "pending_at_half_life",
            "row": renewal,
            "doors": [current, ("registered", now + 1000, now - 1000, True)],
            "pending_door": 1,
        },
        {
            "name": "pending_key_gone",
            "row": renewal,
            "doors": [current, ("registered", now + 3 * day, now - 100, False)],
            "pending_door": 1,
        },
        {
            "name": "pending_without_door",
            "doors": [("registered", now + 3 * day, now - 100, True)],
        },
    ]
    specs += _withdraw_specs(w, renewal, current, retiring, refused)
    specs += _step_specs(w, renewal, current, retiring)
    specs += _publish_specs(w, renewal, current, refused)
    # Last, so the cases before them keep their generated ids: a request
    # whose ts the store couldn't keep is the store's failure, not the relay's.
    specs += [
        {
            "name": "relay_ts_not_kept",
            "interactive": True,
            "script": {"create_door": [["ts_not_kept", "disk full"]]},
        },
        {
            "name": "relay_ts_not_kept_worker",
            "script": {"create_door": [["ts_not_kept", "disk full"]]},
        },
    ]
    signed_pending, _ = w.signed(
        seq=now - 5, issued_at=now - 5, door=w.door(now + 3 * day), owner_domain=None
    )
    for spec in specs:
        if spec["name"] == "pending_registered":
            spec["pending"] = signed_pending.bytes
    return {
        "context": {
            "now": PLAN_NOW,
            "lifetime": ROUND_LIFETIME,
            "refusal_status": REFUSAL_STATUS,
            "stop_renewing": sorted(STOP_RENEWING),
            "not_registered": sorted(NOT_REGISTERED),
            "pending_door": sorted(PENDING_DOOR),
            "min_token_left_secs": MIN_TOKEN_LEFT_SECS,
            "expiry_slack_secs": EXPIRY_SLACK_SECS,
            "relay": DRAFT_RELAY,
            "seeds": DRAFT_SEEDS,
            "directories": [
                {"host": d.host, "keys": [_b64(k) for k in d.keys]} for d in w.drafts.directories
            ],
        },
        "cases": [_round_case(w, spec) for spec in specs],
    }


def _round_outputs() -> dict[Path, str]:
    """One round's cases, and the withdrawal's and the worker's, in two
    files (each under the size limit)."""
    data = round_vectors()
    rounds = [c for c in data["cases"] if c["op"] == "round"]
    worker = [c for c in data["cases"] if c["op"] in ("withdraw", "step")]
    publish = [c for c in data["cases"] if c["op"] == "publish"]
    return {
        ROUNDS_OUT: render(data | {"cases": rounds}),
        WORKER_OUT: render(data | {"cases": worker}),
        PUBLISH_OUT: render(data | {"cases": publish}),
    }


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
        KNOCK_REQUESTS_OUT: render(knock_requests_vectors()),
        KNOCK_OWNER_OUT: render(knock_owner_vectors()),
        KNOCK_APPROVE_OUT: render(knock_approve_vectors()),
        KNOCK_ADD_OUT: render(knock_add_vectors()),
        KNOCK_PASS_OUT: render(knock_pass_vectors()),
        KNOCK_SEND_OUT: render(knock_send_vectors()),
        KNOCK_WELCOME_OUT: render(knock_welcome_vectors()),
        DRAFTS_OUT: render(drafts_vectors()),
        OWNER_DOMAINS_OUT: render(owner_domain_vectors()),
        SCHEDULE_OUT: render(schedule_vectors()),
        KNOCKS_OUT: render(knock_lookup_vectors()),
        PLANS_OUT: render(plans_vectors()),
        **_round_outputs(),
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
