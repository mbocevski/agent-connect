"""The coverage-transfer map: for each ``python_internal`` test in
``daemon/tests`` (``daemon/tests/contract.toml``, ``scripts/classify_tests.py``),
what covers the same behaviour on the Rust runtime, so nothing only those
tests pin is lost when the Python runtime is deleted (ADR-011, phase 3).

``daemon/tests/coverage-transfer.toml`` has one entry per such test:

* ``area``: the test's module, without ``test_``;
* ``reaches``: what made it ``python_internal`` (from the classification);
* ``status``: ``unreviewed``; ``covered``, with ``covered_by`` naming what
  covers it; ``gap``, with a ``note`` saying what a new test must show;
  ``rewrite``, with a ``note``, for a test of code that stays in Python
  (the CLI, the host's gate, the route table) that must be rewritten
  without the Python runtime, not deleted with it; or ``obsolete``, with a
  ``note`` saying why there is no behaviour to keep;
* ``covered_by``: references, each one of
  ``<path>.rs::<test fn>`` (a Rust test), ``harness/tests/<file>.py::<test>``
  (a harness scenario) or ``testdata/<file>.json#<case name>`` (a shared
  vector case);
* ``candidates``: what the generator suggests for a reviewer to check:
  Rust tests, harness scenarios and vector files ranked by how many words
  their names share with the test's. Only a suggestion: computed when a
  test enters the map, and kept as it was after that.

A test that isn't ``python_internal`` can still use the Python runtime and
go with it. Its entry is written by hand, with ``by_hand``, why the test is
in the map, in place of ``reaches``. ``--write`` keeps it, and every check
applies to it. One whose test is gone is listed, never dropped.

``python scripts/coverage_transfer.py --write`` writes the file again,
keeping each entry's ``status``, ``covered_by`` and ``note``, adding new
tests as ``unreviewed`` and dropping those no longer ``python_internal``.
An entry keeps its ``candidates`` too, so a write changes only the
entries it adds or drops; ``--write --refresh-candidates`` suggests them
again for every unreviewed entry.
``--check`` (the default) fails if a status is unknown, if a ``covered``
entry names nothing or something that doesn't exist, or if a ``gap``,
``rewrite`` or ``obsolete`` entry has no note; it prints the count of each
status. A test that isn't in the map yet counts as ``unreviewed``, and an
entry whose test is no longer ``python_internal`` is left aside: both are
listed, and neither fails, so that adding or moving a test breaks no one
else's change. ``--strict`` fails unless nothing is ``unreviewed`` or a
``gap``: what must hold before the Python runtime is deleted.

A second map does the same for the harness's scenarios that don't run on
the Rust node: ``harness/tests/coverage-transfer/<area>.toml``, one file per
area (``HARNESS_AREAS``; a file in none is written to ``unsorted.toml``). A
scenario runs on the node when its file is
marked ``rust_wired``, its ``hosts`` mark (if any) names ``rust`` and it has
no ``rust_pending`` mark. So does one about a host itself, which the
harness lists (``HOST_SCENARIOS`` in ``python_nodes.py``), when it starts a
node, its ``hosts`` mark (if any) names ``daemon`` or ``embedded`` and it
isn't pending: both run the Rust node. Every other ``test_*`` function has an entry, with
``why`` in place of ``reaches``. There, a harness scenario in ``covered_by``
must be one that runs on the node.
"""

from __future__ import annotations

import ast
import json
import math
import re
import sys
import tomllib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, cast

#: One test's entry in the map.
Entry = dict[str, Any]

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "daemon" / "tests" / "contract.toml"
OUT = ROOT / "daemon" / "tests" / "coverage-transfer.toml"
#: Where Rust tests are looked for.
RUST_ROOTS = ("runtime/src", "runtime/tests", "core/src", "core/tests", "core-py/src")
HARNESS = "harness/tests"
#: Where the harness lists the scenarios about a host itself.
PYTHON_NODES = "harness/src/agentconnect_harness/python_nodes.py"
TESTDATA = "testdata"
HARNESS_OUT = ROOT / "harness" / "tests" / "coverage-transfer"
#: The areas of the harness's map, each with its scenario files (without
#: ``test_`` and ``.py``). Every file with a scenario that doesn't run on the
#: Rust node is in exactly one.
UNSORTED = "unsorted"
HARNESS_AREAS = {
    "a2a": "a2a_facade a2a_group a2a_inbound task_requests unsolicited_task_updates",
    "delivery": (
        "api api_shapes cancellation cli_lifecycle deliveries_api delivery_waits "
        "directory_write_limit embedded embedded_lifecycle event_retention examples expiry "
        "headless isolation_api multi_adapter offline_status readme review_t60 "
        "sdk_attach_fallback sdk_modes sdk_task_followup sender_binding slow_agents"
    ),
    "discovery": "knocks listing rule_group_close rules_auto rules_inert rust_knocks safety_policy",
    "engine": (
        "agent_names binaries cluster_close commit_wedge core_errors crash_consistency "
        "daemon_failures daemon_flows data_dir_compat envelope_validation fail_alone "
        "fail_alone_paths poison_messages storage_at_rest wal_decision"
    ),
    "freshness": (
        "beacons fork_watch freshness freshness_anchored sas_mismatch sas_runs scenarios succession"
    ),
    "groups": (
        "floor group_acceptance group_leave_safety group_membership group_release group_roles "
        "inbox_retention instance_hint introductions invite_uses join_replay join_sender "
        "limits_e2e loop_guard queue_overflow rejoin relay_limits replayed_daemon_messages "
        "replica_provisioning settled_retention"
    ),
    "harness": (
        "advance_until proxy_waits rust_host rust_marks rust_node_stop timeout_policy twin"
    ),
    "mcp": "mcp mcp_poison",
}
STATUSES = ("unreviewed", "covered", "gap", "rewrite", "obsolete")
#: The statuses whose entry must say why in its note.
NOTED = ("gap", "rewrite", "obsolete")
#: What fixes a map that doesn't match the classification.
WRITE = "just coverage-map --write"
#: How many candidates an entry suggests, and the least score one needs.
CANDIDATES = 3
MIN_SCORE = 0.3
#: taplo's column width (``taplo.toml``), which the written file keeps to.
COLUMNS = 100
#: Words that say nothing about the behaviour a test pins.
_STOP_WORDS = (
    "a an the is are be been its it it's to of in on and or as for with by at from that this "
    "these those when then than not no but if so test tests do does doesn't don't isn't "
    "aren't can can't one two any all each every only still also has have gets get got "
    "into out over after before while what which who whose"
)
STOP = frozenset(_STOP_WORDS.split())
#: The shortest word whose plural "s" is taken off.
STEM_FROM = 5

RUST_TEST = re.compile(
    # Attributes and line comments may stand between the test's and its ``fn``.
    r"#\[(?:tokio::)?test\b[^\]]*\]\s*(?:(?:#\[[^\]]*\]|//[^\n]*\n)\s*)*"
    r"(?:pub\s+)?(?:async\s+)?fn\s+(\w+)"
)
PY_TEST = re.compile(r"^\s*(?:async\s+)?def\s+(test_\w+)", re.MULTILINE)

HEADER = """\
# The coverage-transfer map (ADR-011, phase 3): for each python_internal test
# in daemon/tests, what covers the same behaviour on the Rust runtime.
# Written by scripts/coverage_transfer.py --write, which keeps each entry's
# status, covered_by and note; edit those three by hand. An entry with
# by_hand (why the test is here) instead of reaches is one for a test that
# isn't python_internal: written by hand, and kept as it is.
#
# status: unreviewed | covered (covered_by names it) | gap (note: what a new
# test must show) | rewrite (note: a test of Python code that stays, to
# rewrite without the Python runtime) | obsolete (note: why there is no
# behaviour to keep).
# covered_by: "<path>.rs::<test fn>", "harness/tests/<file>.py::<test>" or
# "testdata/<file>.json#<case name>".
# candidates: the generator's suggestions, by shared words; check them.
"""


HARNESS_HEADER = """\
# The coverage-transfer map (ADR-011, phase 3) of the harness's scenarios that
# don't run on the Rust node, area "{area}": what covers the same behaviour on
# the Rust runtime. Written by scripts/coverage_transfer.py --write, which
# keeps each entry's status, covered_by and note; edit those three by hand.
#
# status: unreviewed | covered (covered_by names it) | gap (note: what a new
# test must show) | rewrite (note: a test of Python code that stays, to
# rewrite without the Python runtime) | obsolete (note: why there is no
# behaviour to keep).
# covered_by: "<path>.rs::<test fn>", "harness/tests/<file>.py::<test>" (one
# that runs on the node) or "testdata/<file>.json#<case name>".
# candidates: the generator's suggestions, by shared words; check them.
# why: what keeps the scenario off the node.
"""


def words(name: str) -> set[str]:
    """The meaningful words of a test's or a file's name, lightly stemmed."""
    out: set[str] = set()
    for part in re.findall(r"[a-z0-9]+", name.lower()):
        w = str(part)
        if not w or w in STOP or w.isdigit():
            continue
        out.add(w[:-1] if len(w) >= STEM_FROM and w.endswith("s") and not w.endswith("ss") else w)
    return out


def score(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / math.sqrt(len(a) * len(b))


def rust_tests(root: Path = ROOT) -> dict[str, set[str]]:
    """``<path>::<fn>`` of every Rust test, with its words."""
    out: dict[str, set[str]] = {}
    for top in RUST_ROOTS:
        for path in sorted((root / top).rglob("*.rs")):
            rel = path.relative_to(root).as_posix()
            for name in RUST_TEST.findall(path.read_text(encoding="utf-8")):
                out[f"{rel}::{name}"] = words(name)
    return out


def harness_tests(root: Path = ROOT) -> dict[str, set[str]]:
    """``<path>::<test>`` of every harness scenario, with its words."""
    out: dict[str, set[str]] = {}
    for path in sorted((root / HARNESS).rglob("test_*.py")):
        rel = path.relative_to(root).as_posix()
        for name in PY_TEST.findall(path.read_text(encoding="utf-8")):
            out[f"{rel}::{name}"] = words(name.removeprefix("test_"))
    return out


def vector_files(root: Path = ROOT) -> dict[str, set[str]]:
    """Every shared vector file, with the words of its name."""
    return {
        path.relative_to(root).as_posix(): words(path.stem)
        for path in sorted((root / TESTDATA).rglob("*.json"))
        if "manifest.d" not in path.parts and path.name != "MANIFEST.json"
    }


Marks = list[tuple[str, list[str]]]


def _marks(node: ast.AST, aliases: dict[str, Marks]) -> Marks:
    """Every ``pytest.mark.<name>`` under ``node``, with its string
    arguments; a module-level name whose value holds marks (a mark, or a
    list of parameters) counts as those marks."""
    found: Marks = []
    for item in ast.walk(node):
        if isinstance(item, ast.Name) and item.id in aliases:
            found += aliases[item.id]
            continue
        call = item if isinstance(item, ast.Call) else None
        attr = call.func if call else item
        if (
            isinstance(attr, ast.Attribute)
            and isinstance(attr.value, ast.Attribute)
            and attr.value.attr == "mark"
        ):
            args = call.args if call else []
            values = [
                str(a.value)
                for a in args
                if isinstance(a, ast.Constant) and isinstance(a.value, str)
            ]
            found.append((attr.attr, values))
    return found


def _module_marks(tree: ast.Module) -> tuple[Marks, dict[str, Marks]]:
    """A file's ``pytestmark``, and the module-level names that hold marks."""
    module: Marks = []
    aliases: dict[str, Marks] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        found = _marks(node.value, aliases)
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            if target.id == "pytestmark":
                module = found
            elif found:
                aliases[target.id] = found
    return module, aliases


def host_scenarios(root: Path = ROOT) -> Mapping[str, tuple[str, ...] | None]:
    """The harness's ``HOST_SCENARIOS``: each file's scenarios about a host
    itself, ``None`` for all of them. Read from the source: this script runs
    without the harness installed."""
    tree = ast.parse((root / PYTHON_NODES).read_text(encoding="utf-8"))
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "HOST_SCENARIOS"
            and node.value is not None
        ):
            return cast("dict[str, tuple[str, ...] | None]", ast.literal_eval(node.value))
    msg = f"no HOST_SCENARIOS in {PYTHON_NODES}"
    raise ValueError(msg)


def _starts_a_node(test: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Whether the test takes a cluster, the harness's or one its file makes
    (``readme_cluster``), or a group made in it."""
    return any(a.arg == "group" or a.arg.endswith("cluster") for a in test.args.args)


def _shipped(module: Marks, own: Marks) -> bool:
    """Whether a scenario about a host itself, with these marks, has a case
    on the daemon or the SDK's embedded agent, which run the Rust node."""
    hosts = next((args for name, args in [*own, *module] if name == "hosts"), None)
    pending = any(name == "rust_pending" for name, _ in [*module, *own])
    return not pending and (hosts is None or not {"daemon", "embedded"}.isdisjoint(hosts))


def _why(module: Marks, own: Marks) -> str | None:
    """What keeps a test with these marks off the node, if anything does."""
    if not any(name == "rust_wired" for name, _ in module):
        return "not wired"
    hosts = next((args for name, args in [*own, *module] if name == "hosts"), None)
    if hosts is not None and "rust" not in hosts:
        return f"hosts {', '.join(hosts)}"
    if any(name == "rust_pending" for name, _ in [*module, *own]):
        return "rust_pending"
    return None


def off_node(
    source: str, about_a_host: Callable[[str], bool] = lambda _test: False
) -> dict[str, str]:
    """The test functions of a scenario file that don't run on the Rust node,
    each with why. ``about_a_host``: whether the harness lists the test in
    its host scenarios."""
    tree = ast.parse(source)
    module, aliases = _module_marks(tree)
    out = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if not node.name.startswith("test_"):
            continue
        parts = [*node.decorator_list, node.args]
        own = [mark for part in parts for mark in _marks(part, aliases)]
        if about_a_host(node.name) and _starts_a_node(node) and _shipped(module, own):
            continue
        why = _why(module, own)
        if why is not None:
            out[node.name] = why
    return out


def python_only_scenarios(root: Path = ROOT) -> dict[str, str]:
    """``test_<file>.py::<test>`` of every scenario that doesn't run on the
    Rust node, and why."""
    listed = host_scenarios(root)
    out = {}
    for path in sorted((root / HARNESS).glob("test_*.py")):
        tests = listed.get(path.stem.removeprefix("test_"), ())

        def about_a_host(test: str, tests: tuple[str, ...] | None = tests) -> bool:
            return tests is None or test in tests

        for name, why in off_node(path.read_text(encoding="utf-8"), about_a_host).items():
            out[f"{path.name}::{name}"] = why
    return out


def harness_area(test: str) -> str | None:
    """The area of a scenario's file, if it has one."""
    name = area_of(test)
    return next((a for a, files in HARNESS_AREAS.items() if name in files.split()), None)


def internal_tests(contract: Path = CONTRACT) -> dict[str, str]:
    """The ``python_internal`` tests and what each reaches."""
    return dict(tomllib.loads(contract.read_text(encoding="utf-8"))["python_internal"])


def with_by_hand(tests: dict[str, str], kept: dict[str, Entry]) -> dict[str, str]:
    """``tests``, and those of the entries kept by hand with why each is
    there."""
    return tests | {t: str(e["by_hand"]) for t, e in kept.items() if "by_hand" in e}


def gone_by_hand(kept: dict[str, Entry], tests: Path = CONTRACT.parent) -> list[str]:
    """The entries kept by hand whose test doesn't exist, one line each."""

    def there(test: str) -> bool:
        file, _, name = test.partition("::")
        path = tests / file
        return path.exists() and name in PY_TEST.findall(path.read_text(encoding="utf-8"))

    return [
        f"{t}: kept by hand, but the test is gone: fix or remove it"
        for t, e in sorted(kept.items())
        if "by_hand" in e and not there(t)
    ]


def area_of(test: str) -> str:
    return test.split("::", 1)[0].removesuffix(".py").removeprefix("test_")


def candidates(test: str, pool: dict[str, set[str]]) -> list[str]:
    """The best-scoring references for ``test``: its own words, with a
    bonus for a reference whose path shares a word with the test's module."""
    module, name = test.split("::", 1)
    mine, area = words(name.removeprefix("test_")), words(area_of(module))
    ranked = []
    for ref, theirs in pool.items():
        s = score(mine, theirs)
        if s and area & words(ref.split("::", 1)[0].rsplit("/", 1)[-1]):
            s += 0.2
        if s >= MIN_SCORE:
            ranked.append((-s, ref))
    return [ref for _, ref in sorted(ranked)[:CANDIDATES]]


def generate(
    tests: dict[str, str],
    kept: dict[str, Entry],
    pool: dict[str, set[str]],
    *,
    refresh_candidates: bool = False,
    why: str = "reaches",
) -> dict[str, Entry]:
    """The map's entries: ``kept``'s fields over fresh ones. A kept candidate
    that is no longer in ``pool`` (its test or file is gone) is dropped. An
    entry's candidates are suggested again only when it is new, when the
    dropped ones were all it had, or when ``refresh_candidates`` asks for it
    and the entry is unreviewed. An entry that had none keeps none: the
    generator found nothing for it then, and a write mustn't touch it for
    every Rust test added since."""
    out = {}
    for test in sorted(tests):
        old = kept.get(test, {})
        reviewed = old.get("status", "unreviewed") != "unreviewed"
        had = old.get("candidates")
        still = [ref for ref in had or [] if ref in pool]
        keep = had is not None and (still or not had) and (reviewed or not refresh_candidates)
        out[test] = {
            "area": area_of(test),
            "by_hand" if "by_hand" in old else why: tests[test],
            "status": old.get("status", "unreviewed"),
            "covered_by": list(old.get("covered_by", [])),
            "note": old.get("note", ""),
            "candidates": still if keep else candidates(test, pool),
        }
    return out


def render(entries: dict[str, Entry], header: str = HEADER, why: str = "reaches") -> str:
    lines = [header]
    for test, e in entries.items():
        lines.append(f"[{json.dumps(test)}]")
        for key in ("area", "by_hand" if "by_hand" in e else why, "status"):
            lines.append(f"{key} = {json.dumps(e[key])}")
        for key in ("covered_by", "candidates"):
            lines.extend(_array(key, e[key]))
        lines.append(f"note = {json.dumps(e['note'])}")
        lines.append("")
    return "\n".join(lines)


def _array(key: str, items: list[str]) -> list[str]:
    """``key = [...]`` as taplo formats it (``taplo.toml``): on one line
    when it fits the column width, else one item a line."""
    one = f"{key} = [{', '.join(json.dumps(i) for i in items)}]"
    if len(one) <= COLUMNS:
        return [one]
    return [f"{key} = [", *(f"    {json.dumps(i)}," for i in items), "]"]


def resolves(ref: str, rust: dict[str, set[str]], harness: dict[str, set[str]], root: Path) -> bool:
    """Whether ``ref`` names a Rust test, a harness scenario or a vector case
    that exists."""
    if ref in rust or ref in harness:
        return True
    file, sep, case = ref.partition("#")
    path = root / file
    if not sep or not case or not file.startswith(f"{TESTDATA}/") or not path.is_file():
        return False
    return case in _case_names(json.loads(path.read_text(encoding="utf-8")))


def _case_names(value: object) -> set[str]:
    """Every ``name`` of an object anywhere in a vector file."""
    names: set[str] = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if isinstance(item.get("name"), str):
                names.add(item["name"])
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return names


#: Whether a port has merged or landed, or is on main: true the day it is
#: written and stale the day the port lands, with nothing then telling the
#: reader. Merging alone isn't in it: a commit merges in MLS ("a merged
#: commit", `merge_pending_commit`). Nor are the domain's own words
#: ("pending", "not yet").
PORT_STATUS = re.compile(
    r"\bunmerged\b|\bnot.merged\b|\blands?\b|\blanded\b|\blanding\b|\bon main\b"
    # A merge said not to have happened yet, or due: "isn't merged", "yet to
    # merge", "when it merges". "Until" isn't one: MLS says "until the
    # commit merges".
    r"|\b(isn.?t|is not|not yet|hasn.?t|yet to)\b[\w\s']{0,15}\bmerg"
    r"|\bwhen (it|the port) merges\b"
)


def says_port_status(note: str) -> bool:
    """Whether `note` says a port's merge status, read case-blind, with any
    run of whitespace (a non-breaking space too) as one space and a curly
    apostrophe as a straight one."""
    text = " ".join(note.replace("\u2019", "'").lower().split())
    return PORT_STATUS.search(text) is not None


def problems(
    entries: dict[str, Entry],
    tests: dict[str, str],
    rust: dict[str, set[str]],
    harness: dict[str, set[str]],
    root: Path = ROOT,
) -> list[str]:
    """Why the listed tests' entries are wrong, one line each; nothing when
    they are right."""
    out: list[str] = []
    for test, e in entries.items():
        if test not in tests:
            continue  # its test is gone or moved: it claims nothing any more
        status, refs, note = e.get("status"), e.get("covered_by", []), e.get("note", "")
        if status not in STATUSES:
            out.append(f"{test}: unknown status {status!r}")
        elif status == "covered" and not refs:
            out.append(f"{test}: covered by nothing")
        elif status in NOTED and not note.strip():
            out.append(f"{test}: {status} without a note")
        if not e.get("by_hand", "why").strip():
            out.append(f"{test}: by_hand doesn't say why the test is in the map")
        if says_port_status(note):
            out.append(
                f"{test}: the note says whether a port has merged, which goes stale the day "
                "it does; say what a test must show, and keep the reminder in the port's issue. "
                "For an MLS fact, say what holds instead (\"the commit stays out of the group's "
                'state until it is confirmed")'
            )
        out.extend(
            f"{test}: {ref} isn't a Rust test, a harness scenario or a testdata case"
            for ref in refs
            if not resolves(ref, rust, harness, root)
        )
    return out


def unlisted(entries: dict[str, Entry], tests: dict[str, str]) -> list[str]:
    """What the map and the tests disagree on without it being wrong: the
    tests with no entry, and the entries whose test is gone or moved."""
    missing, gone = sorted(set(tests) - set(entries)), sorted(set(entries) - set(tests))
    out: list[str] = [f"{t}: not in the map, so unreviewed" for t in missing]
    out.extend(f"{t}: no longer needs an entry" for t in gone)
    return out


def current(entries: dict[str, Entry], tests: dict[str, str]) -> dict[str, Entry]:
    """An entry for every test, the missing ones ``unreviewed``."""
    return {t: entries.get(t, {"status": "unreviewed"}) for t in tests}


def counts(entries: dict[str, Entry]) -> dict[str, int]:
    tally = dict.fromkeys(STATUSES, 0)
    for e in entries.values():
        if e.get("status") in tally:
            tally[e["status"]] += 1
    return tally


def load_harness(out: Path = HARNESS_OUT) -> dict[str, dict[str, Entry]]:
    """The harness map's files, by area."""
    return {
        path.stem: tomllib.loads(path.read_text(encoding="utf-8"))
        for path in sorted(out.glob("*.toml"))
    }


def harness_entries(files: dict[str, dict[str, Entry]]) -> dict[str, Entry]:
    """The harness map's files as one."""
    return {test: e for listed in files.values() for test, e in listed.items()}


def harness_problems(
    files: dict[str, dict[str, Entry]],
    tests: dict[str, str],
    rust: dict[str, set[str]],
    harness: dict[str, set[str]],
    root: Path = ROOT,
) -> list[str]:
    """Why the harness map is wrong, one line each."""
    seen: dict[str, str] = {}
    out = []
    for area, listed in files.items():
        for test in listed:
            if test in seen:
                out.append(f"{test}: in {seen[test]}.toml and {area}.toml")
            seen[test] = area
    # Only a scenario that runs on the node covers anything.
    on_node = {r: w for r, w in harness.items() if r.rsplit("/", 1)[-1] not in tests}
    return out + problems(harness_entries(files), tests, rust, on_node, root)


def write_harness(
    tests: dict[str, str],
    kept: dict[str, dict[str, Entry]],
    pool: dict[str, set[str]],
    *,
    refresh_candidates: bool = False,
    out: Path = HARNESS_OUT,
) -> None:
    """The harness map's files written again, one per area that has entries."""
    pool = {r: w for r, w in pool.items() if r.rsplit("/", 1)[-1] not in tests}
    old = {test: e for listed in kept.values() for test, e in listed.items()}
    entries = generate(tests, old, pool, refresh_candidates=refresh_candidates, why="why")
    out.mkdir(parents=True, exist_ok=True)
    for area in sorted({*kept, *HARNESS_AREAS, UNSORTED}):
        mine = {
            t: e | {"area": area}
            for t, e in entries.items()
            if (harness_area(t) or UNSORTED) == area
        }
        path = out / f"{area}.toml"
        if mine:
            path.write_text(
                render(mine, HARNESS_HEADER.format(area=area), why="why"), encoding="utf-8"
            )
        else:
            path.unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    kept = tomllib.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    tests = with_by_hand(internal_tests(), kept)
    scenarios = python_only_scenarios()
    rust, harness = rust_tests(), harness_tests()
    strict = "--strict" in argv
    if argv in (["--write"], ["--write", "--refresh-candidates"]):
        refresh = "--refresh-candidates" in argv
        pool = rust | harness | vector_files()
        entries = generate(tests, kept, pool, refresh_candidates=refresh)
        OUT.write_text(render(entries), encoding="utf-8")
        write_harness(scenarios, load_harness(), pool, refresh_candidates=refresh)
    elif argv in ([], ["--check"], ["--strict"], ["--check", "--strict"]):
        entries = kept
    else:
        print(
            "usage: coverage_transfer.py [--check] [--strict] | --write [--refresh-candidates]",
            file=sys.stderr,
        )
        return 2
    files = load_harness()
    listed = harness_entries(files)
    found = problems(entries, tests, rust, harness)
    found += harness_problems(files, scenarios, rust, harness)
    for line in found:
        print(line, file=sys.stderr)
    if found:
        print(
            f"coverage-transfer: {len(found)} problem(s): fix covered_by and notes",
            file=sys.stderr,
        )
    for line in unlisted(entries, tests) + unlisted(listed, scenarios):
        print(f"{line} ({WRITE})")
    for line in gone_by_hand(entries):
        print(line)
    left = 0
    for half, mapped in (
        ("daemon", current(entries, tests)),
        ("harness", current(listed, scenarios)),
    ):
        tally = counts(mapped)
        left += tally["unreviewed"] + tally["gap"]
        print(f"{half}: " + ", ".join(f"{n} {status}" for status, n in tally.items()))
    if strict and left:
        print(f"coverage-transfer: {left} test(s) still unreviewed or a gap", file=sys.stderr)
    return 1 if found or (strict and left) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
