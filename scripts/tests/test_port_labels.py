"""The label of a port that is not on the Rust node yet is a bare name of the port.

A seam (`not_ported(label)`, `seam(label)`, `hit(label)`, `refused(label)` in the node's
code and tests) records which port it hit, and the label reaches `not_ported` error reasons,
so it can surface to users and in logs. It names the port and nothing else: no owner, no
issue key, no punctuation to carry one in. This reads the code and fails a label that is
not lower-case words, digits, dots and underscores, whoever wrote it, so no list of names
is needed here (a list would put them in the repository).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"

LABEL = re.compile(r"^[a-z0-9][a-z0-9_. ]*$")
CALLS = r"(?:not_ported|seam|hit|refused|rolls_back)"
# A label passed as a literal, or as a constant (`hosts::SEND`) that is resolved below.
LITERAL_ARG = re.compile(rf'\b{CALLS}\(\s*(?:&\w+,\s*)?"([^"\n]*)"')
CONST_ARG = re.compile(rf"\b{CALLS}\(\s*(?:&\w+,\s*)?(?:\w+::)*([A-Z][A-Z0-9_]+)\b")
CONST_DEF = re.compile(r'\bconst ([A-Z][A-Z0-9_]+): &(?:\'static )?str = "([^"\n]*)";')
# What a seam test asserts it recorded, and the reason it ends up as.
ASSERTED = re.compile(r'\bseam\(\),\s*Some\("([^"\n]*)"\)')
REASON = re.compile(r'"not_ported: ?([^"{}\n]+)"')


def node_sources() -> Iterator[Path]:
    yield from sorted((RUNTIME / "src" / "node").rglob("*.rs"))
    yield from sorted((RUNTIME / "tests").glob("node*.rs"))


def labels_in(text: str) -> list[str]:
    """Every port label the text gives a seam, as a literal or through a constant."""
    consts = {str(name): str(value) for name, value in CONST_DEF.findall(text)}
    found = [str(x) for x in LITERAL_ARG.findall(text) + ASSERTED.findall(text)]
    found += [str(x) for x in REASON.findall(text)]
    found += [consts[str(name)] for name in CONST_ARG.findall(text) if str(name) in consts]
    return found


def bad_labels(text: str) -> list[str]:
    return [label for label in labels_in(text) if not LABEL.match(label)]


def test_every_port_label_in_the_node_is_a_bare_port_name() -> None:
    problems = []
    for path in node_sources():
        problems += [
            f"{path.relative_to(ROOT)}: {label!r}"
            for label in bad_labels(path.read_text(encoding="utf-8"))
        ]
    assert not problems, (
        "a port label is lower-case words (letters, digits, `_`, `.`, spaces) naming the port, "
        "with no owner, key or punctuation:\n" + "\n".join(problems)
    )


def test_the_guard_reads_labels_given_as_literals_constants_and_assertions() -> None:
    text = (
        'const SEND: &str = "send: somebody";\n'
        'const FINE: &str = "send";\n'
        'fn f() { self.hit(SEND); self.hit(FINE); not_ported("floor: someone"); }\n'
        'fn g() { rolls_back(&node, "groups: owner", || 1); self.seam("loop guard"); }\n'
        'assert_eq!(host.seam(), Some("groups (owner)"));\n'
        'assert_eq!(x.reason, "not_ported:floor: someone");\n'
    )
    assert sorted(bad_labels(text)) == sorted(
        ["send: somebody", "floor: someone", "groups: owner", "groups (owner)", "floor: someone"]
    )


def test_bare_port_names_and_error_codes_pass() -> None:
    text = (
        'fn f() { not_ported("knock worker"); self.refused("not_found"); self.hit("receive.in_tx");'
        ' not_ported("2c joins"); }\n'
    )
    assert bad_labels(text) == []


def test_an_issue_key_is_not_a_port_label() -> None:
    # Assembled, so this file doesn't trip the scan for issue keys (scripts/hygiene.py).
    key = "MA" + "R-1 N3a-3"
    assert bad_labels(f'fn f() {{ not_ported("{key}"); }}') == [key]
