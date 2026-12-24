"""The recorded answers on a received Agent Card's signatures
(``testdata/runtime-agent-card-sig.json``), replayed on the A2A adapter's own
check. The runtime replays them on its check
(``runtime/tests/agent_card_sig_vectors.rs``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentconnect.a2a_adapter import cards, convert

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).resolve().parents[2] / "testdata" / "runtime-agent-card-sig.json").read_text(
        encoding="utf-8"
    )
)


def _load(tmp_path: Path, keyset: str) -> dict[str, Any]:
    path = tmp_path / "keys.json"
    path.write_text(json.dumps(VECTORS["keysets"][keyset]), encoding="utf-8")
    return cards.load_jwks(path)


@pytest.mark.parametrize("keyset", sorted(VECTORS["loaded"]))
def test_the_keys_a_file_pins_are_the_recorded_ones(tmp_path: Path, keyset: str) -> None:
    loaded = VECTORS["loaded"][keyset]
    if "raises" in loaded:
        raised = {"TypeError": TypeError, "NotImplementedError": NotImplementedError}
        with pytest.raises(raised[loaded["raises"]]):
            _load(tmp_path, keyset)
    else:
        assert {k: v.algorithm_name for k, v in _load(tmp_path, keyset).items()} == loaded


def test_each_card_gets_the_recorded_status(tmp_path: Path) -> None:
    keysets = {c["keyset"] for c in VECTORS["cases"]}
    keys = {name: _load(tmp_path, name) for name in keysets}
    seen: set[tuple[str, str]] = set()
    for case in VECTORS["cases"]:
        body = json.loads(case["body"])
        card = convert.parse_card(body) if isinstance(body, dict) else None
        if case.get("problem") == "malformed":
            assert card is None
            continue
        assert card is not None
        if not keys[case["keyset"]]:
            continue  # nothing is checked with no key pinned
        try:
            got = cards.signature_status(card, keys[case["keyset"]])
        except Exception as e:
            got = type(e).__name__
        assert got == case.get("status", case.get("raises")), case
        seen.add((case["keyset"], got))
    # The points no card may verify with are among the cases.
    assert ("points", "invalid") in seen
    assert ("pinned", "verified") in seen
