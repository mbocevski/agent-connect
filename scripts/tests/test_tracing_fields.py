"""Every field of a tracing call in the Rust runtime is a hashed id, a
static string or a numeric code (`runtime/src/log.rs`).

`log.rs` redacts a field by its name, from a list of names that suggest
content (`REDACTED_FIELDS`), so a field of peer text under another name would
reach the log. This reads the runtime's sources and fails any tracing call
whose field:

* has a name that isn't on `ALLOWED`, which is the list of the fields the
  runtime logs and what each is (a new field is added there on purpose, with
  its value reviewed), or is on the redacted list;
* is an identifier (`ID_FIELDS`: group, message, journal entry, event, identity
  and the like) whose value isn't a `hid` or `hid_str` call or a local made
  from one just above (a `let` in the previous lines);
* has a value of any other form than a literal, a path (`reason`,
  `failure.reason`, `J::NAME`), `x.len()` or a call of `ALLOWED_CALLS`: no
  `format!`, `to_string`, `clone`, reference or index of something that may
  hold content.

Not checked: what a path's value is (a code, by the runtime's convention
that the fields below name), which only review can say. What the lint settles
is that no new kind of field, and no value built from content, gets in
without this file changing with it.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

RUNTIME = Path(__file__).resolve().parents[2] / "runtime" / "src"
LOG_RS = RUNTIME / "log.rs"

# Fields that carry an identifier: logged as a `hid` tag only.
ID_FIELDS = {"group", "msg", "msg_id", "entry", "event_id", "identity", "mailbox", "sender"}

# Fields that carry a code, a count, a static name or an error's kind. The
# value's form is checked (below); that it is a code is the convention.
CODE_FIELDS = {
    "adapter",
    "attempt",
    "code",
    "error",
    "keystore",
    "kind",
    "length",
    "max",
    "owner",
    "path",
    "port",
    "problem",
    "r#type",
    "reason",
    "rules",
    "runs",
    "seam",
    "step",
    "t",
    "what",
    "why",
    "worker",
}

ALLOWED = ID_FIELDS | CODE_FIELDS

# The calls a value may make: an error's kind, a frame type the engine knows,
# a length and an Option's default.
ALLOWED_CALLS = {"kind", "logged_type", "len", "unwrap_or_default"}
HASHES = {"hid", "hid_str"}

MACRO = re.compile(r"\b(?:tracing::)?(?:error|warn|info|debug|trace)!\(")
LITERAL = re.compile(
    r'^(?:"[^"\\]*"|-?\d[\d_]*(?:\.\d+)?(?:_?[ui](?:8|16|32|64|size)|_?f(?:32|64))?|true|false)$'
)
PATH = re.compile(r"^[A-Za-z_][\w]*(?:(?:\.|::)[A-Za-z_][\w]*)*$")
CALL = re.compile(r"^([A-Za-z_][\w:.]*?)\((.*)\)$", re.S)


def redacted_names() -> set[str]:
    text = LOG_RS.read_text(encoding="utf-8")
    block = text[text.index("REDACTED_FIELDS") :]
    block = block[: block.index("];")]
    return set(re.findall(r'"(\w+)"', block))


def close_of(text: str, open_at: int) -> int:
    """The index of the `)` that closes the `(` at `open_at`, skipping strings."""
    depth, i, in_string = 0, open_at, False
    while i < len(text):
        c = text[i]
        if in_string:
            if c == "\\":
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("an unclosed macro call")


def split_args(text: str) -> list[str]:
    """The top-level, comma-separated arguments of a call."""
    parts: list[str] = []
    depth, current, in_string, i = 0, "", False, 0
    while i < len(text):
        c = text[i]
        if in_string:
            current += c
            if c == "\\":
                current += text[i + 1]
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
            current += c
        elif c in "([{":
            depth += 1
            current += c
        elif c in ")]}":
            depth -= 1
            current += c
        elif c == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += c
        i += 1
    if current.strip():
        parts.append(current.strip())
    return parts


def fields(call_args: str) -> list[tuple[str, str]]:
    """`(name, value)` of each field; the message (a string literal) is not one."""
    out: list[tuple[str, str]] = []
    for arg in split_args(call_args):
        if arg.startswith('"'):
            continue
        name, sep, value = arg.partition("=")
        if sep and re.match(r"^[\w#]+$", name.strip()):
            out.append((name.strip(), value.strip()))
        else:
            bare = arg.lstrip("%?").strip()
            out.append((bare, bare))
    return out


def made_from_a_hash(text: str, at: int, local: str) -> bool:
    """The nearest `let` before `at` that binds `local` makes it from a `hid` call."""
    window = "\n".join(text[:at].splitlines()[-60:])
    binding = re.compile(r"\blet\s+(?:mut\s+)?([^=;{}]+?)\s*=(?!=)")
    for m in reversed(list(binding.finditer(window))):
        if re.search(rf"\b{re.escape(local)}\b", m.group(1)):
            statement = window[m.end() :].split(";", 1)[0]
            return any(re.search(rf"\b{h}\(", statement) for h in HASHES)
    return False


def problems_in(text: str, name: str = "<source>") -> list[str]:
    redacted = redacted_names()
    found: list[str] = []
    for m in MACRO.finditer(text):
        args = text[m.end() : close_of(text, m.end() - 1)]
        line = text[: m.start()].count("\n") + 1
        for field, value in fields(args):
            where = f"{name}:{line}: field `{field}`"
            if field in redacted or field not in ALLOWED:
                found.append(f"{where} is not an allowed tracing field")
                continue
            expr = value.lstrip("%?").strip()
            call = CALL.match(expr)
            if call and call.group(1).split("::")[-1] in HASHES:
                continue
            if field in ID_FIELDS:
                local = expr.split(".")[0]
                if PATH.match(expr) and made_from_a_hash(text, m.start(), local):
                    continue
                found.append(f"{where} is an identifier that is not a `hid` tag: `{value}`")
                continue
            if LITERAL.match(expr) or PATH.match(expr):
                continue
            if call and call.group(1).split(".")[-1].split("::")[-1] in ALLOWED_CALLS:
                continue
            found.append(f"{where} has a value of a form that may hold content: `{value}`")
    return found


def sources() -> list[Path]:
    return sorted(
        p
        for p in RUNTIME.rglob("*.rs")
        if p != LOG_RS and p.name != "tests.rs" and "tests" not in p.relative_to(RUNTIME).parts[:-1]
    )


def test_every_tracing_field_of_the_runtime_is_a_hashed_id_a_static_string_or_a_code() -> None:
    problems = []
    for path in sources():
        problems += problems_in(path.read_text(encoding="utf-8"), str(path.relative_to(RUNTIME)))
    assert not problems, "\n".join(problems)


def test_the_lint_sees_the_runtimes_tracing_calls() -> None:
    """A lint that found no call would pass for nothing."""
    calls = sum(len(MACRO.findall(p.read_text(encoding="utf-8"))) for p in sources())
    assert calls > 80, calls


def test_the_allowed_names_do_not_include_a_name_the_log_redacts() -> None:
    assert not (ALLOWED & redacted_names())


GOOD = [
    'tracing::warn!(reason = "returned", attempt = 2_u64, "x");',
    'tracing::error!(error = "StorageError", "x");',
    'let tag = crate::log::hid_str(Some(g));\ntracing::warn!(group = %tag, adapter, "x");',
    'tracing::warn!(group = %crate::log::hid_str(Some(group)), "x");',
    'tracing::warn!(length = raw.len(), max = MAX_FRAME, "x");',
    'tracing::error!(worker = J::NAME, reason = ?failure.kind, "x");',
    'tracing::error!(t = logged_type(t), error = %reason, "x");',
    "let (group, id) = (hid_str(a), hid_str(b));\n"
    'tracing::info!(r#type = kind, group = %group, event_id = %id, "x");',
]

BAD = [
    ('tracing::info!(text = "hello", "x");', "not an allowed tracing field"),
    ('tracing::info!(body = "hello", "x");', "not an allowed tracing field"),
    ('tracing::info!(note = %peer_note, "x");', "not an allowed tracing field"),
    ('tracing::info!(reason = format!("{}", body), "x");', "may hold content"),
    ('tracing::info!(reason = body.to_string(), "x");', "may hold content"),
    ('tracing::info!(reason = &body, "x");', "may hold content"),
    ('tracing::info!(reason = rows[0], "x");', "may hold content"),
    ('tracing::info!(group = %group_id, "x");', "not a `hid` tag"),
    ('let group = group_id.clone();\ntracing::info!(group = %group, "x");', "not a `hid` tag"),
    ('tracing::info!(msg_id, "x");', "not a `hid` tag"),
]


@pytest.mark.parametrize("snippet", GOOD)
def test_what_the_runtime_logs_passes(snippet: str) -> None:
    assert problems_in(snippet) == []


@pytest.mark.parametrize(("snippet", "why"), BAD)
def test_a_field_of_a_new_kind_or_built_from_content_fails(snippet: str, why: str) -> None:
    found = problems_in(snippet)
    assert len(found) == 1, found
    assert why in found[0]


def test_a_field_under_a_name_the_log_redacts_fails_even_when_allowed_by_value() -> None:
    assert problems_in('tracing::info!(nonce = "n", "x");')
    assert problems_in('tracing::info!(invite_secret = 1, "x");')


# -- a derived Debug over a field that holds content ---------------------------------------
#
# `runtime/src/redact.rs` gives a type that holds content a `Debug` that hides it. A new
# type that derives `Debug` over a field named like content would print it, so this fails
# one, unless the field is named below with the reason it holds none.

CONTENT_NAMES = re.compile(
    r"^(body|payload|inner|plaintext|note|text|content|token|secret|url|nonce|sig|signature|"
    r"raw|frame|invite_url|invite_secret|db_key|data|request|response|headers|message)$"
)
NOT_CONTENT = re.compile(r"\b(bool|u8|u16|u32|u64|usize|i32|i64|f64|Duration|Instant)\b")

# (file, type, field): why it is no content.
EXEMPT = {
    ("agent_card.rs", "Field", "json"): "a static field name",
    ("config.rs", "DirectoryConfig", "url"): "the configured base URL of a directory",
    ("deliver.rs", "Cursors", "inner"): "a mutex of the cursors' positions",
    ("errors.rs", "ApiError", "message"): "the error's text for the human, fixed in the code",
    ("groups.rs", "CoreRefusal", "message"): "the core's refusal text, fixed in the core",
    ("listing.rs", "Warning", "message"): "a warning's text, fixed in the code",
    ("platform/pinned.rs", "PinnedRequest", "request"): "an `HttpRequest`, which redacts itself",
    ("relay.rs", "FrameSender", "bytes"): "a semaphore of the bytes in flight",
}


def derived_debug_fields(text: str) -> list[tuple[str, str, str]]:
    """`(type, field, declared type)` of every field of a struct that derives `Debug`."""
    found: list[tuple[str, str, str]] = []
    for m in re.finditer(
        r"#\[derive\(([^)]*)\)\]\s*(?:#\[[^\]]*\]\s*|//[^\n]*\n\s*)*(?:pub(?:\([^)]*\))?\s+)?"
        r"struct\s+(\w+)(?:<[^>]*>)?\s*(\{|\()",
        text,
    ):
        if "Debug" not in [x.strip() for x in m.group(1).split(",")]:
            continue
        open_at = m.end() - 1
        close = {"{": "}", "(": ")"}[m.group(3)]
        depth, i = 0, open_at
        while i < len(text):
            depth += (text[i] == m.group(3)) - (text[i] == close)
            if depth == 0:
                break
            i += 1
        body = re.sub(r"^\s*///.*$", "", text[open_at + 1 : i], flags=re.M)
        if m.group(3) == "{":
            for f in re.finditer(
                r"^\s*(?:pub(?:\([^)]*\))?\s+)?(\w+):\s*([^\n]+?),?\s*$", body, re.M
            ):
                found.append((str(m.group(2)), str(f.group(1)), str(f.group(2))))
        else:
            found.append((m.group(2), "0", body.strip()))
    return found


def test_no_type_derives_debug_over_a_field_named_like_content() -> None:
    problems = []
    for path in sources():
        rel = str(path.relative_to(RUNTIME))
        for ty, field, declared in derived_debug_fields(path.read_text(encoding="utf-8")):
            if (
                CONTENT_NAMES.match(field)
                and not NOT_CONTENT.search(declared)
                and (rel, ty, field) not in EXEMPT
            ):
                problems.append(f"{rel}: `{ty}.{field}: {declared}` derives Debug")
    assert not problems, (
        "give the type a `redacting_debug!` (runtime/src/redact.rs), or name the field in "
        "EXEMPT with why it holds no content:\n" + "\n".join(problems)
    )


def test_the_debug_lint_sees_a_derived_struct_and_ignores_a_redacting_one() -> None:
    derived = (
        "#[derive(Clone, Debug)]\npub struct A {\n    pub body: String,\n    pub id: u32,\n}\n"
    )
    assert ("A", "body", "String") in derived_debug_fields(derived)
    redacting = "#[derive(Clone)]\npub struct B {\n    pub body: String,\n}\n"
    assert derived_debug_fields(redacting) == []
    tuple = "#[derive(Debug)]\nstruct C(Vec<u8>);\n"
    assert derived_debug_fields(tuple) == [("C", "0", "Vec<u8>")]


def test_every_exemption_names_a_field_that_still_exists() -> None:
    seen = set()
    for path in sources():
        rel = str(path.relative_to(RUNTIME))
        for ty, field, _declared in derived_debug_fields(path.read_text(encoding="utf-8")):
            seen.add((rel, ty, field))
    stale = [k for k in EXEMPT if k not in seen]
    assert not stale, f"exemptions for fields that no longer derive Debug: {stale}"
