"""The log events `docs/config.md` promises are the ones the Rust runtime logs:
each at its level, with its fields. People filter and alert on them, so one
that is renamed, or that a new runtime doesn't log, fails here."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType

DOC = Path(__file__).resolve().parents[2] / "docs" / "config.md"
MARKER = "<!-- log-events:"
LEVELS = {"info": "info", "warning": "warn", "error": "error"}
CALL = re.compile(r"\btracing::(info|warn|error)!\(")
#: A record the log writes itself, past `tracing` (`runtime/src/log.rs`).
RECORD = re.compile(
    r'level: Level::(INFO|WARN|ERROR),\s*logger: [^\n]*,\s*event: "(\w+)"\.into\(\),'
    r"\s*fields: vec!\[(.*?)\],\n",
    re.DOTALL,
)
FIELD = re.compile(r'\("(\w+)"\.into\(\),')
NAME = re.compile(r'^"(\w+)"$')


def _tracing_lint() -> ModuleType:
    """The reader of tracing calls beside this file."""
    path = Path(__file__).with_name("test_tracing_fields.py")
    spec = importlib.util.spec_from_file_location("tracing_fields_reader", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lint = _tracing_lint()
Shape = tuple[str, frozenset[str]]


def documented(text: str) -> dict[str, Shape]:
    """Each event of the table under the marker: its level and fields."""
    table = text.split(MARKER, 1)[1].split("-->", 1)[1].strip().split("\n\n", 1)[0]
    events: dict[str, Shape] = {}
    for row in table.splitlines()[2:]:
        event, level, names, _ = (c.strip() for c in row.strip("|").split("|"))
        name = event.strip("`")
        assert name not in events, f"{name} is listed twice"
        events[name] = (LEVELS[level], frozenset(re.findall(r"`(\w+)`", names)))
    return events


def logged(text: str) -> list[tuple[str, Shape]]:
    """Each tracing call of a source: its event, level and fields."""
    out: list[tuple[str, Shape]] = []
    for call in CALL.finditer(text):
        args = text[call.end() : lint.close_of(text, call.end() - 1)]
        name = NAME.match(lint.split_args(args)[-1])
        if name:
            names = frozenset(f.removeprefix("r#") for f, _ in lint.fields(args))
            out.append((name.group(1), (call.group(1), names)))
    return out


def recorded(text: str) -> list[tuple[str, Shape]]:
    """Each record the log writes itself: its event, level and fields."""
    return [
        (event, (level.lower(), frozenset(FIELD.findall(fields))))
        for level, event, fields in RECORD.findall(text)
    ]


def mismatches(events: dict[str, Shape], calls: list[tuple[str, Shape]]) -> list[str]:
    found = []
    for event, shape in events.items():
        shapes = {s for name, s in calls if name == event}
        if not shapes:
            found.append(f"`{event}` is documented and never logged")
        elif shapes != {shape}:
            found.append(f"`{event}` is documented as {shape} and logged as {shapes}")
    return found


def test_the_documented_events_are_logged_at_their_level_with_their_fields() -> None:
    events = documented(DOC.read_text(encoding="utf-8"))
    assert len(events) > 20
    calls = [c for path in lint.sources() for c in logged(path.read_text(encoding="utf-8"))]
    calls += recorded(lint.LOG_RS.read_text(encoding="utf-8"))
    problems = mismatches(events, calls)
    assert not problems, f"{lint.RUNTIME}:\n" + "\n".join(problems)


def test_a_renamed_event_another_level_or_another_field_fails() -> None:
    doc = (
        f"{MARKER} -->\n\n| Event | Level | Fields | Meaning |\n|---|---|---|---|\n"
        "| `gone` | warning | `code` | m |\n\nafter\n"
    )
    events = documented(doc)
    assert events == {"gone": ("warn", frozenset({"code"}))}
    assert mismatches(events, logged('tracing::warn!(code = %e.code, "gone");')) == []
    for source in (
        'tracing::warn!(code, "went");',
        'tracing::info!(code, "gone");',
        'tracing::warn!(reason, "gone");',
        'tracing::warn!("gone");',
    ):
        assert len(mismatches(events, logged(source))) == 1, source


def test_a_record_the_log_writes_itself_is_read_too() -> None:
    record = (
        "Record {\n    level: Level::WARN,\n    logger: module_path!().to_owned(),\n"
        '    event: "gone".into(),\n    fields: vec![\n        ("type".into(), a),\n'
        '        ("count".into(), Value::Number(b.into())),\n    ],\n}'
    )
    assert recorded(record) == [("gone", ("warn", frozenset({"type", "count"})))]
