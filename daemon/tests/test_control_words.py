"""Control words (pause reasons, capability adapter names and accepted part
kinds) are `[a-z0-9._/-]{1,64}` in both runtimes; a body with another word is
malformed and dropped. Every word this code sends fits, so narrowing them
breaks no peer."""

from __future__ import annotations

import random
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, override

import pytest

from agentconnect.a2a_adapter import A2AAdapter, A2AOptions
from agentconnect.adapter import Capabilities, RecordingAdapter
from agentconnect.callback import CallbackAdapter
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.deliveries import DeliveryQueue
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime
from agentconnect.schemas import CONTROL_WORD, normalize
from agentconnect.sse import SseAdapter
from agentconnect.webhook import WebhookAdapter

NOW = 1_800_000_000
ACCEPTED = ["text", "data", "text/plain", "a2a", "restricted-webhook", "a.b_c-d/0", "x" * 64]
REFUSED = ["", "Text", "text plain", "a+b", "x" * 65, "é", "line\nbreak", "tab\t", "😀"]


def _bodies(word: Any) -> list[tuple[str, dict[str, Any]]]:
    return [
        ("control.pause", {"reason": word}),
        ("control.capabilities", {"adapters": [word], "accepts": []}),
        ("control.capabilities", {"adapters": [], "accepts": [word]}),
    ]


@pytest.mark.parametrize("word", ACCEPTED)
def test_a_control_word_is_kept(word: str) -> None:
    for kind, body in _bodies(word):
        assert normalize(kind, body) == body, (kind, word)


@pytest.mark.parametrize("word", REFUSED)
def test_anything_else_makes_the_body_malformed(word: str) -> None:
    for kind, body in _bodies(word):
        assert normalize(kind, body) is None, (kind, word)


def test_a_task_id_isnt_a_control_word() -> None:
    """A2A task ids and tenants are the peer's own identifiers: any string."""
    body = {"id": "Task 7/Ünïcode", "tenant": "Tenant A"}
    assert normalize("a2a.task_cancel", body) == body


def test_every_word_this_code_sends_is_a_control_word(tmp_path: Path) -> None:
    """The pause reason the loop guard sends, and every built-in adapter's
    accepted part kinds (adapter names aren't sent: `adapters` is empty)."""
    sent = {"loop_guard"}
    sent |= set(Capabilities().accepts)
    sent |= set(A2AAdapter(A2AOptions(data_dir=tmp_path)).capabilities().accepts)
    sent |= set(RecordingAdapter().capabilities().accepts)
    for adapter in (
        CallbackAdapter,
        DeliveryQueue,
        SseAdapter,
        WebhookAdapter,
    ):
        # capabilities() is a constant of the class: no instance state.
        sent |= set(adapter.capabilities(object.__new__(adapter)).accepts)  # ty: ignore[invalid-argument-type]
    assert sent >= {"text", "data", "loop_guard"}
    for word in sorted(sent):
        assert CONTROL_WORD.fullmatch(word), word


class _Odd(RecordingAdapter):
    """A custom adapter that declares a part kind no peer would accept."""

    @override
    def capabilities(self) -> Capabilities:
        return Capabilities(accepts=["text", "Image/PNG"])


async def test_a_word_a_peer_would_refuse_is_left_out_of_the_capabilities(
    tmp_path: Path, rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Else every peer drops the whole message and never learns the rest."""
    odd = _Odd()
    rt = Runtime(
        Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=tmp_path / "data",
            keystore="file",
            default_adapter=odd.name,
        ),
        adapters=[odd],
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )
    try:
        engine = rt._engine
        gid = engine.create_group("g", "")
        sent: list[tuple[str, dict[str, Any]]] = []
        monkeypatch.setattr(
            engine, "send_message", lambda _g, body, kind, **_kw: sent.append((kind, body))
        )
        await engine.send_capabilities(gid)
        assert sent == [("control.capabilities", {"adapters": [], "accepts": ["text"]})]
        assert normalize(*sent[0]) is not None
    finally:
        await rt.stop(flush=0)
