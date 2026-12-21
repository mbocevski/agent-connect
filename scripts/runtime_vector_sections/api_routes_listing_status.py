"""Vectors of the runtime-api-routes-listing-status.json file: what the
Python's local API answers ``GET /v0/listing`` while this daemon has a
published listing with a knock waiting (``ApiServer._listing_status``), for
the route the Rust node binds (``runtime/src/api_server/handlers/listings.rs``).

Who knocks is the human's to know (docs/discovery.md): the human's answer
counts the pending knocks and the dropped ones, and the agent's leaves both
out. The setup is a published listing, its door, a pending knock on it and
another listing's door.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-listing-status.json"

DIRECTORY = "directory.example.org"


def _setup(start: int) -> list[list[Any]]:
    door = (
        "INSERT INTO doors (door_id, directory, name, secret, expires_at, created_at, state) "
        "VALUES (?, ?, ?, NULL, ?, ?, 'published')"
    )
    return [
        [
            "INSERT INTO listings (directory, name, state, content, token, token_expires_at, "
            "seq, max_signed_seq, published_at, created_at, updated_at) "
            "VALUES (?, 'alice', 'published', '{}', 'tok', ?, 1, 1, ?, ?, ?)",
            [DIRECTORY, start + 86_400, start, start, start],
        ],
        [door, ["d-alice", DIRECTORY, "alice", start + 3_600, start]],
        [door, ["d-bob", DIRECTORY, "bob", start + 3_600, start]],
        [
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, "
            "identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status) "
            "VALUES ('kn-1', 'k-1', 'd-alice', ?, 'alice', 'ac:v0:knocker', 'mb-k', 'kp-1', "
            "?, ?, ?, 'pending')",
            [DIRECTORY, start, start + 3_600, start],
        ],
    ]


def _cases() -> list[dict[str, Any]]:
    return [
        *routes.matrix("listing_status/published", "GET", "/v0/listing"),
        routes.case("listing_status/published/human_again", "GET", "/v0/listing", "human"),
    ]


def vectors(gen: Any) -> dict[str, Any]:
    return routes.record(
        Path(gen.ROOT),
        (
            "The Python's local API answering the listing's status with a published listing and "
            "a knock waiting on a copy of testdata/data-dir, by token kind, socket and gate: the "
            "pending and dropped knocks are the human's."
        ),
        _setup(routes.START),
        _cases(),
    )
