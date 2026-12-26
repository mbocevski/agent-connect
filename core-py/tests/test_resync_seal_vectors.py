"""`testdata/resync-seal.json` (ADR-014, SPEC §9.6): the seal around a re-sync
request opens through the bindings, and independently of the core from the
bytes the SPEC gives; what doesn't open or is refused does so here too; and
the rules for the kept keys and the named epochs, computed again."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

import agentconnect_core as ac

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"
VECTORS: dict[str, Any] = json.loads((TESTDATA / "resync-seal.json").read_text("utf-8"))
COMMIT: dict[str, Any] = VECTORS["commit"]


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


GROUP = b64d(VECTORS["group_id"])


def keys_of(case: dict[str, Any]) -> dict[int, bytes]:
    return {k["epoch"]: b64d(k["key"]) for k in case["keys"]}


def open_ct(case: dict[str, Any], keys: dict[int, bytes]) -> bytes | None:
    return ac.open_resync_request(
        b64d(case["ct"]),
        group_id=b64d(case.get("group_id", VECTORS["group_id"])),
        epoch=case["epoch"],
        sender=case.get("sender", VECTORS["sender"]),
        keys=keys,
    )


def u64(n: int) -> bytes:
    return n.to_bytes(8, "big")


def unpad(padded: bytes) -> bytes:
    size = int.from_bytes(padded[:4], "big")
    request, zeros = padded[4 : 4 + size], padded[4 + size :]
    assert len(request) == size
    assert not any(zeros)
    return request


@pytest.mark.parametrize("case", VECTORS["sealed"], ids=lambda c: c["name"])
def test_a_sealed_request_opens_with_any_one_key(case: dict[str, Any]) -> None:
    for epoch, key in keys_of(case).items():
        assert open_ct(case, {epoch: key}) == case["request"].encode()


@pytest.mark.parametrize("case", VECTORS["sealed"], ids=lambda c: c["name"])
def test_the_bytes_are_what_the_spec_says(case: dict[str, Any]) -> None:
    ct, keys = b64d(case["ct"]), keys_of(case)
    assert len(ct) == (8192 if len(case["request"]) < 5000 else 24576)
    version, count = ct[0], ct[1]
    assert (version, count) == (0, len(keys))
    entries = [ct[2 + i * 68 : 2 + (i + 1) * 68] for i in range(count)]
    epochs = [int.from_bytes(e[:8], "big") for e in entries]
    assert epochs == list(keys)
    assert epochs == sorted(set(epochs), reverse=True)
    assert epochs[0] == case["epoch"]
    bound = GROUP + u64(case["epoch"]) + VECTORS["sender"].encode() + bytes([count])
    bound += b"".join(map(u64, epochs))
    own = {
        ChaCha20Poly1305(keys[epoch]).decrypt(
            entry[8:20], entry[20:], b"agentconnect/v0/resync-key" + bound + u64(epoch)
        )
        for epoch, entry in zip(epochs, entries, strict=True)
    }
    assert len(own) == 1
    body = ct[2 + count * 68 :]
    padded = ChaCha20Poly1305(own.pop()).decrypt(
        body[:12], body[12:], b"agentconnect/v0/resync-body" + bound
    )
    assert unpad(padded) == case["request"].encode()


@pytest.mark.parametrize("case", VECTORS["unopened"], ids=lambda c: c["name"])
def test_what_no_key_opens_is_no_error(case: dict[str, Any]) -> None:
    assert open_ct(case, keys_of(case)) is None


@pytest.mark.parametrize("case", VECTORS["refused"], ids=lambda c: c["name"])
def test_a_wrong_form_or_request_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises(ac.AgentConnectError) as e:
        open_ct(case, keys_of(VECTORS["sealed"][0]))
    assert (str(e.value), e.value.kind) == (case["error"], case["kind"])


def test_the_commit_carries_the_request() -> None:
    sealed, key = b64d(COMMIT["sealed"]), b64d(COMMIT["key"])
    request = VECTORS["sealed"][0]["request"].encode()
    epoch = COMMIT["epoch"]
    opened = ac.open_resync_commit(sealed, group_id=GROUP, commit_epoch=epoch, key=key)
    assert opened == request
    assert (len(sealed), sealed[0]) == (8192, 0)
    aad = b"agentconnect/v0/resync-commit" + GROUP + u64(epoch)
    assert unpad(ChaCha20Poly1305(key).decrypt(sealed[1:13], sealed[13:], aad)) == request


@pytest.mark.parametrize("case", COMMIT["invalid"], ids=lambda c: c["name"])
def test_a_commit_with_another_seal_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises(ac.AgentConnectError) as e:
        ac.open_resync_commit(
            b64d(case["sealed"]),
            group_id=b64d(case["group_id"]),
            commit_epoch=case["epoch"],
            key=b64d(case["key"]),
        )
    assert (str(e.value), e.value.kind) == (case["error"], case["kind"])


def test_a_key_or_group_of_another_length_is_refused() -> None:
    case = VECTORS["sealed"][0]
    with pytest.raises(ValueError, match="32 bytes"):
        open_ct(case, {case["epoch"]: b"short"})
    with pytest.raises(ValueError, match="group_id must be 16 bytes"):
        open_ct({**case, "group_id": case["ct"][:8]}, {})
    with pytest.raises(ValueError, match="32 bytes"):
        ac.open_resync_commit(b"", group_id=GROUP, commit_epoch=1, key=b"short")


def test_which_keys_are_kept() -> None:
    for case in VECTORS["keeps"]:
        epoch, current = case["epoch"], case["current"]
        power = epoch & -epoch
        assert case["kept"] == (epoch == 0 or current - epoch < 4096 * power), case


def test_which_epochs_are_named() -> None:
    for case in VECTORS["names"]:
        first, epoch = case["first"], case["epoch"]
        powers = [2**k for k in range(54) if 2**k <= epoch]
        order = [*range(epoch, epoch - 8, -1), first]
        for power in powers[3:]:
            last = epoch // power * power
            order += [last, last - power]
        order += [(first // power + 1) * power for power in reversed(powers)]
        fitting = dict.fromkeys(e for e in order if first <= e <= epoch)
        assert case["named"] == sorted(list(fitting)[:48], reverse=True), case
