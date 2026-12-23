"""The tables the reference docs are generated from stay complete."""

from __future__ import annotations

import dataclasses
import inspect
import json
import re
from pathlib import Path

from agentconnect import cli_json, cli_support, config
from agentconnect.runtime import api, errors
from agentconnect.shapes import Opt, conforms


def test_exit_codes_table_covers_every_constant() -> None:
    constants = {
        name: value
        for name, value in vars(cli_support).items()
        if re.fullmatch(r"EXIT_[A-Z]+", name) and isinstance(value, int)
    }
    assert {(code, name) for code, name, _ in cli_support.EXIT_CODES} == {
        (v, n) for n, v in constants.items()
    }
    for code, _name, meaning in cli_support.EXIT_CODES:
        assert meaning
        assert code in range(8)


def test_every_config_field_has_a_key_or_is_code_only() -> None:
    fields = {f.name for f in dataclasses.fields(config.Config)}
    keyed = [k.field for k in config.CONFIG_KEYS]
    # Only the keys of an array of tables share a field; they say their type.
    single = [k.field for k in config.CONFIG_KEYS if not k.kind]
    assert len(set(single)) == len(single)
    assert not set(single) & {k.field for k in config.CONFIG_KEYS if k.kind}
    assert set(keyed) <= fields
    assert fields - set(keyed) == config.CONFIG_FIELDS_WITHOUT_KEY


def test_config_keys_are_section_dot_name_and_documented() -> None:
    for key in config.CONFIG_KEYS:
        section, dot, name = key.key.partition(".")
        assert dot
        sections = {
            "relay",
            "daemon",
            "policy",
            "api",
            "webhook",
            "sse",
            "sdk",
            "a2a",
            "isolation",
            "directory",
            "listing",
            "knock",
            "groups",
        }
        assert section in sections
        assert name
        assert key.doc
        assert key.default


def test_config_env_overrides_are_read_by_the_loader() -> None:
    # load_config finds the file and reads it, then config_from_tables applies
    # the rest.
    readers = (config.load_config, config._config_path, config.config_from_tables)
    source = "".join(inspect.getsource(f) for f in readers)
    for key in config.CONFIG_KEYS:
        if key.env:
            assert f'"{key.env}"' in source
    for name, _doc in config.CONFIG_ENV_EXTRA:
        assert f'"{name}"' in source


def test_every_route_spec_has_a_handler_and_is_unique() -> None:
    seen = set()
    for spec in api.ROUTE_SPECS:
        assert callable(getattr(api.ApiServer, spec.handler))
        assert (spec.method, spec.path) not in seen
        seen.add((spec.method, spec.path))
        assert spec.summary
        assert spec.path.startswith("/v0/")


def test_error_table_lists_every_status_the_server_maps() -> None:
    documented = {(status, code) for status, code, _ in api.API_ERRORS}
    for code, status in errors.ERROR_STATUS.items():
        assert (status, code) in documented
    for status, code, meaning in api.API_ERRORS:
        assert meaning
        assert status in api.STATUS_TEXT, code


RUST_SOURCES = Path(__file__).resolve().parents[2] / "runtime" / "src"
# The helpers of the Rust runtime that build an error answer from a code. A new helper
# is added here on purpose, so that its codes are read too.
CODE_FIRST_HELPERS = ("refuse", "refused", "conflict", "RelayError::refused")
STATUS_FIRST_HELPERS = ("ApiError::new", "api", "refuse")
CODE_FIRST = re.compile(
    r"(?<![\w:])(?:" + "|".join(map(re.escape, CODE_FIRST_HELPERS)) + r')\(\s*"([a-z_0-9]+)"'
)
STATUS_FIRST = re.compile(
    r"(?<![\w:.])(?:" + "|".join(map(re.escape, STATUS_FIRST_HELPERS)) + r")"
    r'\(\s*\d{3}\s*,\s*"([a-z_0-9]+)"'
)
TEST_MODULE = re.compile(r"^#\[cfg\(test\)\]\s*\n\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", re.M)
# Codes the Rust routes build that never reach a caller as an answer, each with why.
NEVER_ANSWERED = {
    "bad_intent": (
        "a policy intent is made by the runtime itself (a policy change, an ownership or role "
        "change), never read from a request; an unknown one is a bug that fails the outbox row"
    ),
    "lifetime": (
        "an automatic approval's Add found its connection's lifetime over: the worker records "
        "it as the request's failure reason; no request is answering"
    ),
    "rule_withdrawn": (
        "an automatic approval's Add found its rule gone: the worker records it as the "
        "request's failure reason; no request is answering"
    ),
    "not_ported": (
        "answered only while the Rust node lacks a route (501), which the Python runtime "
        "never does; it ends at the cut-over, when every route is served"
    ),
}


# Answered by both runtimes and missing from the reference.
UNDOCUMENTED = {
    (409, "no_sse_adapter"),
    (409, "not_permitted"),
    (409, "tier_group"),
    (429, "busy"),
}


def rust_error_codes(text: str) -> set[str]:
    """The error codes the production code of one Rust source builds, through the helpers
    above. Everything from a `#[cfg(test)] mod` to the end of the file is test code."""
    test = TEST_MODULE.search(text)
    text = text[: test.start()] if test else text
    found = [str(code) for code in CODE_FIRST.findall(text) + STATUS_FIRST.findall(text)]
    return set(found)


def rust_route_codes() -> set[str]:
    codes: set[str] = set()
    for path in sorted(RUST_SOURCES.rglob("*.rs")):
        if path.name == "tests.rs" or path.name.endswith("_tests.rs") or "tests" in path.parts:
            continue
        codes |= rust_error_codes(path.read_text(encoding="utf-8"))
    return codes


def documented_errors() -> set[tuple[int, str]]:
    table = json.loads((RUST_SOURCES / "api_server" / "errors.json").read_text(encoding="utf-8"))
    assert all(e["meaning"] for e in table)
    return {(e["status"], e["code"]) for e in table}


def test_every_error_code_the_rust_routes_answer_is_documented() -> None:
    documented = {code for _, code in documented_errors() | UNDOCUMENTED}
    missing = rust_route_codes() - documented - set(NEVER_ANSWERED)
    assert not missing, (
        f"{sorted(missing)} are answered by the Rust routes and not in errors.json: "
        "document each (status and meaning), or list it in NEVER_ANSWERED with the reason"
    )


def test_every_refusal_the_routes_recorded_is_documented_with_its_status() -> None:
    """The refusals in the route vectors, which the Rust routes repeat."""
    recorded = set()
    for path in sorted((RUST_SOURCES.parents[1] / "testdata").glob("runtime-api-routes-*.json")):
        for case in json.loads(path.read_text(encoding="utf-8"))["cases"]:
            answer = case["answer"]
            if case["kind"] == "same" and answer and answer["status"] >= 400:
                recorded.add((answer["status"], json.loads(answer["body"])["code"]))
    assert recorded - documented_errors() - UNDOCUMENTED == set()
    assert not UNDOCUMENTED & documented_errors(), "documented now: remove it"


def test_the_never_answered_list_holds_only_codes_that_are_built_and_not_documented() -> None:
    documented = {code for _, code in documented_errors()}
    built = rust_route_codes()
    assert set(NEVER_ANSWERED) <= built, "a code that no route builds any more: remove it"
    assert not set(NEVER_ANSWERED) & documented, "a documented code needs no reason here"
    assert all(NEVER_ANSWERED.values())


def test_the_scan_reads_each_helper_and_skips_test_code() -> None:
    source = """
fn f() -> Result<(), Error> {
    Err(refuse("a_code", "m"))?;
    Err(conflict(
        "b_code",
        "m",
    ))?;
    Err(ApiError::new(409, "c_code", "m"))?;
    Err(api(
        422,
        "d_code",
        "m",
    ))?;
    Err(RelayError::refused("e_code", "m"))
}
#[cfg(test)]
mod tests {
    fn t() {
        refuse("only_in_tests", "m");
    }
}
"""
    assert rust_error_codes(source) == {"a_code", "b_code", "c_code", "d_code", "e_code"}
    assert rust_error_codes('fn f() { other("not_a_code", "m"); status_for("x"); }') == set()


def test_json_notes_belong_to_a_schema() -> None:
    assert set(cli_json.NOTES) <= set(cli_json.SCHEMAS)


def test_shape_notation() -> None:
    assert conforms({"a": 1, "b": [None, "x"]}, {"a": "int", "b": [Opt("str")]})
    assert conforms({"a": 1}, {"a": "int", "b?": "str"})
    assert conforms({"a": "x"}, {"a": "int|str"})
    assert conforms({"a": {"anything": 1}}, {"a": "object"})
    assert conforms({"a": 1}, {"a": "any"})
    assert not conforms({"a": True}, {"a": "int"})
    assert not conforms({"a": 1, "extra": 1}, {"a": "int"})
    assert not conforms({}, {"a": "int"})
    assert not conforms([], {"a": "int"})
    assert not conforms({"a": "1"}, {"a": "int"})
    assert not conforms("x", ["str"])
    assert not conforms({"a": 1}, {"a": "nonsense"})
    assert not conforms(1, 5)
