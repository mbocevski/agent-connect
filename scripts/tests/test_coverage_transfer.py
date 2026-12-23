import importlib.util
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

_spec = importlib.util.spec_from_file_location(
    "coverage_transfer", Path(__file__).resolve().parents[1] / "coverage_transfer.py"
)
assert _spec is not None
assert _spec.loader is not None
cm = importlib.util.module_from_spec(_spec)
sys.modules["coverage_transfer"] = cm
_spec.loader.exec_module(cm)


def test_the_committed_map_checks() -> None:
    """Every python_internal test is in the map, and what a reviewed entry
    says resolves: run `python scripts/coverage_transfer.py --write` after
    the classification changes."""
    assert cm.main([]) == 0


def test_the_map_writes_back_as_it_reads() -> None:
    """Writing the committed map again changes nothing a reviewer wrote."""
    entries = tomllib.loads(cm.OUT.read_text(encoding="utf-8"))
    assert tomllib.loads(cm.render(entries)) == entries


def _tree(root: Path) -> None:
    (root / "runtime" / "src").mkdir(parents=True)
    (root / "runtime" / "src" / "knocks.rs").write_text(
        "#[test]\nfn a_knock_on_a_closed_door_is_refused() {}\n"
        '#[tokio::test(flavor = "current_thread")]\n#[should_panic]\n'
        "async fn the_door_closes_after_its_lifetime() {}\n"
        "fn not_a_test() {}\n",
        encoding="utf-8",
    )
    (root / "harness" / "tests").mkdir(parents=True)
    (root / "harness" / "tests" / "test_doors.py").write_text(
        "async def test_a_closed_door_turns_a_knock_away(cluster):\n    pass\n",
        encoding="utf-8",
    )
    (root / "testdata" / "manifest.d").mkdir(parents=True)
    (root / "testdata" / "knock-doors.json").write_text(
        json.dumps({"cases": [{"name": "closed_door"}, {"name": "t\u00fcr"}], "note": "open_door"}),
        encoding="utf-8",
    )
    (root / "testdata" / "manifest.d" / "knock-doors.json").write_text("{}", encoding="utf-8")


def test_the_pools_find_rust_tests_scenarios_and_vector_files(tmp_path: Path) -> None:
    _tree(tmp_path)
    assert sorted(cm.rust_tests(tmp_path)) == [
        "runtime/src/knocks.rs::a_knock_on_a_closed_door_is_refused",
        "runtime/src/knocks.rs::the_door_closes_after_its_lifetime",
    ]
    assert list(cm.harness_tests(tmp_path)) == [
        "harness/tests/test_doors.py::test_a_closed_door_turns_a_knock_away"
    ]
    assert list(cm.vector_files(tmp_path)) == ["testdata/knock-doors.json"]


def test_a_rust_test_is_found_with_comments_among_its_attributes(tmp_path: Path) -> None:
    source = tmp_path / "runtime" / "src" / "a.rs"
    source.parent.mkdir(parents=True)
    source.write_text(
        "#[test]\n#[allow(clippy::too_many_lines)] // why\nfn commented_after() {}\n"
        "#[tokio::test]\n// why\nasync fn commented_between() {}\n"
        "#[test] // why\nfn commented_first() {}\n"
    )
    assert sorted(cm.rust_tests(tmp_path)) == [
        "runtime/src/a.rs::commented_after",
        "runtime/src/a.rs::commented_between",
        "runtime/src/a.rs::commented_first",
    ]


def test_candidates_rank_by_shared_words_and_the_module(tmp_path: Path) -> None:
    _tree(tmp_path)
    pool = cm.rust_tests(tmp_path) | cm.harness_tests(tmp_path)
    got = cm.candidates("test_knocks.py::test_a_knock_on_a_closed_door_is_refused", pool)
    assert got[0] == "runtime/src/knocks.rs::a_knock_on_a_closed_door_is_refused"
    assert cm.candidates("test_x.py::test_nothing_alike_here", pool) == []


def test_writing_again_keeps_what_a_reviewer_wrote(tmp_path: Path) -> None:
    tests = {"test_a.py::test_one": "uses Engine", "test_a.py::test_new": "uses Store"}
    kept = {
        "test_a.py::test_one": {
            "status": "covered",
            "covered_by": ["runtime/src/a.rs::one"],
            "note": "",
            "candidates": ["runtime/src/a.rs::one"],
        },
        "test_a.py::test_gone": {"status": "unreviewed"},
    }
    pool = {"runtime/src/b.rs::new": {"new"}, "runtime/src/a.rs::one": {"one"}}
    out = cm.generate(tests, kept, pool)
    assert list(out) == ["test_a.py::test_new", "test_a.py::test_one"]
    assert out["test_a.py::test_one"]["status"] == "covered"
    assert out["test_a.py::test_one"]["covered_by"] == ["runtime/src/a.rs::one"]
    assert out["test_a.py::test_one"]["candidates"] == ["runtime/src/a.rs::one"]
    assert out["test_a.py::test_new"]["status"] == "unreviewed"
    assert out["test_a.py::test_new"]["candidates"] == ["runtime/src/b.rs::new"]
    assert out["test_a.py::test_new"]["area"] == "a"


def _by_hand() -> dict[str, dict[str, Any]]:
    return {
        "test_a_vectors.py::test_kept": {
            "area": "a_vectors",
            "by_hand": "a check of the recorded answers",
            "status": "obsolete",
            "covered_by": [],
            "candidates": [],
            "note": "It goes with its generator.",
        },
        "test_a.py::test_moved": {"reaches": "uses Engine", "status": "covered"},
    }


def test_writing_again_keeps_an_entry_marked_as_by_hand_and_no_other() -> None:
    """An entry without the mark still goes when its test isn't
    ``python_internal`` any more."""
    kept = _by_hand()
    tests = cm.with_by_hand({"test_a.py::test_one": "uses Store"}, kept)
    out = cm.generate(tests, kept, {"runtime/src/a.rs::kept": {"kept", "vectors"}})
    assert list(out) == ["test_a.py::test_one", "test_a_vectors.py::test_kept"]
    entry = out["test_a_vectors.py::test_kept"]
    assert entry == kept["test_a_vectors.py::test_kept"]
    assert tomllib.loads(cm.render(out))["test_a_vectors.py::test_kept"] == entry
    # Marked, it keeps its mark when it does become python_internal.
    again = cm.with_by_hand({"test_a_vectors.py::test_kept": "uses Store"}, kept)
    assert cm.generate(again, kept, {})["test_a_vectors.py::test_kept"] == entry


def test_an_entry_by_hand_is_checked_and_counted_like_any_other(tmp_path: Path) -> None:
    kept = _by_hand()
    kept["test_a_vectors.py::test_kept"] |= {
        "status": "covered",
        "covered_by": ["runtime/src/a.rs::gone"],
    }
    tests = cm.with_by_hand({}, kept)
    assert cm.problems(kept, tests, {}, {}, tmp_path) == [
        "test_a_vectors.py::test_kept: runtime/src/a.rs::gone isn't a Rust test, "
        "a harness scenario or a testdata case"
    ]
    assert cm.counts(cm.current(kept, tests))["covered"] == 1


def test_an_entry_by_hand_says_why_it_is_there(tmp_path: Path) -> None:
    kept = _by_hand()
    kept["test_a_vectors.py::test_kept"]["by_hand"] = " "
    tests = cm.with_by_hand({}, kept)
    assert cm.problems(kept, tests, {}, {}, tmp_path) == [
        "test_a_vectors.py::test_kept: by_hand doesn't say why the test is in the map"
    ]


def test_an_entry_by_hand_whose_test_is_gone_is_named(tmp_path: Path) -> None:
    """Renamed or deleted, the test shows: the entry stays, and is listed."""
    kept = _by_hand()
    (tmp_path / "test_a_vectors.py").write_text("def test_kept() -> None: ...\n")
    assert cm.gone_by_hand(kept, tmp_path) == []
    (tmp_path / "test_a_vectors.py").write_text("def test_renamed() -> None: ...\n")
    want = ["test_a_vectors.py::test_kept: kept by hand, but the test is gone: fix or remove it"]
    assert cm.gone_by_hand(kept, tmp_path) == want
    (tmp_path / "test_a_vectors.py").unlink()
    assert cm.gone_by_hand(kept, tmp_path) == want


def test_writing_again_keeps_the_candidates_of_an_unreviewed_entry_unless_asked() -> None:
    """A write for one area leaves every other entry as it was: the pool
    moves with every Rust test added, and regenerating each unreviewed
    entry's suggestions would touch rows nobody reviewed."""
    test = "test_a.py::test_new"
    tests = {test: "uses Engine"}
    kept = {test: {"status": "unreviewed", "candidates": ["runtime/src/a.rs::old"]}}
    pool = {"runtime/src/b.rs::new": {"new"}, "runtime/src/a.rs::old": {"old"}}
    assert cm.generate(tests, kept, pool)[test]["candidates"] == ["runtime/src/a.rs::old"]
    refreshed = cm.generate(tests, kept, pool, refresh_candidates=True)
    assert refreshed[test]["candidates"] == ["runtime/src/b.rs::new"]
    reviewed = {test: dict(kept[test], status="gap", note="what a test must show")}
    still = cm.generate(tests, reviewed, pool, refresh_candidates=True)
    assert still[test]["candidates"] == ["runtime/src/a.rs::old"]


def test_a_write_drops_a_candidate_that_is_gone() -> None:
    """A kept candidate whose Rust test, scenario or vector file no longer
    exists is dropped; a row left with none is suggested again, one with
    some left keeps them, and one that had none keeps none."""
    tests = {
        "test_a.py::test_new": "uses Engine",
        "test_a.py::test_old": "uses Engine",
        "test_b.py::test_new": "uses Engine",
    }
    kept = {
        "test_a.py::test_new": {"status": "unreviewed", "candidates": ["runtime/src/gone.rs::x"]},
        "test_a.py::test_old": {
            "status": "unreviewed",
            "candidates": ["runtime/src/gone.rs::x", "runtime/src/a.rs::old"],
        },
        "test_b.py::test_new": {"status": "unreviewed", "candidates": []},
    }
    pool = {"runtime/src/b.rs::new": {"new"}, "runtime/src/a.rs::old": {"old"}}
    out = cm.generate(tests, kept, pool)
    assert out["test_a.py::test_new"]["candidates"] == ["runtime/src/b.rs::new"]
    assert out["test_a.py::test_old"]["candidates"] == ["runtime/src/a.rs::old"]
    assert out["test_b.py::test_new"]["candidates"] == []


def test_refreshing_candidates_is_only_for_a_write() -> None:
    assert cm.main(["--refresh-candidates"]) == 2


def test_the_check_names_each_problem(tmp_path: Path) -> None:
    _tree(tmp_path)
    rust, harness = cm.rust_tests(tmp_path), cm.harness_tests(tmp_path)
    entries = {
        "test_k.py::test_ok": {
            "status": "covered",
            "covered_by": [
                "runtime/src/knocks.rs::a_knock_on_a_closed_door_is_refused",
                "harness/tests/test_doors.py::test_a_closed_door_turns_a_knock_away",
                "testdata/knock-doors.json#closed_door",
            ],
        },
        "test_k.py::test_empty": {"status": "covered", "covered_by": []},
        "test_k.py::test_missing": {
            "status": "covered",
            "covered_by": ["runtime/src/knocks.rs::gone", "testdata/knock-doors.json#open_door"],
        },
        "test_k.py::test_gap": {"status": "gap", "note": " "},
        "test_k.py::test_old": {"status": "obsolete", "note": "only the Python's lock order"},
        "test_k.py::test_cli": {"status": "rewrite", "note": " "},
        "test_k.py::test_odd": {"status": "done"},
        "test_k.py::test_extra": {"status": "unreviewed"},
    }
    tests = dict.fromkeys(set(entries) - {"test_k.py::test_extra"} | {"test_k.py::test_new"}, "")
    assert cm.problems(entries, tests, rust, harness, tmp_path) == [
        "test_k.py::test_empty: covered by nothing",
        "test_k.py::test_missing: runtime/src/knocks.rs::gone isn't a Rust test, a harness "
        "scenario or a testdata case",
        "test_k.py::test_missing: testdata/knock-doors.json#open_door isn't a Rust test, a "
        "harness scenario or a testdata case",
        "test_k.py::test_gap: gap without a note",
        "test_k.py::test_cli: rewrite without a note",
        "test_k.py::test_odd: unknown status 'done'",
    ]
    assert cm.unlisted(entries, tests) == [
        "test_k.py::test_new: not in the map, so unreviewed",
        "test_k.py::test_extra: no longer needs an entry",
    ]
    assert cm.counts(entries) == {
        "unreviewed": 1,
        "covered": 3,
        "gap": 1,
        "rewrite": 1,
        "obsolete": 1,
    }


STALE_NOTES = [
    "pinned by the knocker port (not merged yet): flip it when it merges",
    "the unmerged knocker port pins it",
    "flip to covered when it lands",
    "covered once it has landed",
    "it hasn't landed yet",
    "landing with the knocker port",
    "pinned, but not on main",
    "it hasn\u2019t LANDED",
    "not\u00a0merged\tyet",
    "not   on\n main",
    "pinned once the port isn't merged any more",
    "the knocker's vectors, not yet merged",
    "its vectors are yet to merge",
    "flip to covered when it merges",
    "the knock timer hasn\u2019t merged",
    "its vectors, not-merged yet",
]

FINE_NOTES = [
    "pending deliveries are kept",
    "a pending approval must not be counted",
    "not yet told: the human must hear it once",
    "a rule yet to decide leaves the knock waiting",
    "an island of groups keeps its members",
    "the mainline order is kept",
    "a merged commit is marked out of sync",
    "merge_pending_commit runs once",
    "after the commit merges the epoch moves",
    "it merges the pending commit",
    "until the pending commit merges the epoch stays",
]


def test_a_note_about_when_a_port_merges_is_a_problem(tmp_path: Path) -> None:
    """A note says what a test must show, never whether a port is merged or
    has landed: that goes stale the day it does, and nothing then tells the
    reader, so the port's own issue holds the reminder. Words of the map's
    own domain ("pending", "not yet") stay allowed."""
    _tree(tmp_path)
    rust, harness = cm.rust_tests(tmp_path), cm.harness_tests(tmp_path)
    entries = {
        f"test_k.py::test_stale_{i}": {"status": "gap", "note": n}
        for i, n in enumerate(STALE_NOTES)
    }
    entries |= {
        f"test_k.py::test_fine_{i}": {"status": "gap", "note": n} for i, n in enumerate(FINE_NOTES)
    }
    found = cm.problems(entries, dict.fromkeys(entries, ""), rust, harness, tmp_path)
    assert found == [
        f"test_k.py::test_stale_{i}: the note says whether a port has merged, which goes "
        "stale the day it does; say what a test must show, and keep the reminder in the "
        "port's issue. For an MLS fact, say what holds instead (\"the commit stays out of "
        "the group's state until it is confirmed\")"
        for i in range(len(STALE_NOTES))
    ]


def test_a_vector_case_resolves_by_its_name_only(tmp_path: Path) -> None:
    """A case named with any character resolves; the same text elsewhere in
    the file, not a case's name, doesn't."""
    _tree(tmp_path)
    assert cm.resolves("testdata/knock-doors.json#tür", {}, {}, tmp_path)
    assert not cm.resolves("testdata/knock-doors.json#open_door", {}, {}, tmp_path)


def test_a_reference_outside_testdata_or_without_a_case_doesnt_resolve(tmp_path: Path) -> None:
    _tree(tmp_path)
    for ref in ("testdata/knock-doors.json", "testdata/knock-doors.json#", "other/x.json#a"):
        assert not cm.resolves(ref, {}, {}, tmp_path), ref


def test_an_unknown_argument_is_a_usage_error() -> None:
    assert cm.main(["--nope"]) == 2


SCENARIOS = """\
import pytest

pytestmark = pytest.mark.rust_wired

TCP = pytest.mark.rust_pending("no TCP")
OVER = [pytest.param("unix"), pytest.param("tcp", marks=TCP)]


async def test_on_the_node(cluster):
    pass


@pytest.mark.hosts("daemon", "embedded")
def test_kept_to_python(cluster):
    pass


@pytest.mark.hosts("daemon", "rust")
async def test_on_both(cluster):
    pass


@pytest.mark.rust_pending("not ported")
async def test_pending(cluster):
    pass


@TCP
async def test_pending_by_name(cluster):
    pass


@pytest.mark.parametrize("over", OVER)
async def test_pending_by_a_parameter(cluster, over):
    pass


def helper():
    pass
"""


def test_a_wired_files_scenario_is_off_the_node_only_when_marked() -> None:
    assert cm.off_node(SCENARIOS) == {
        "test_kept_to_python": "hosts daemon, embedded",
        "test_pending": "rust_pending",
        "test_pending_by_name": "rust_pending",
        "test_pending_by_a_parameter": "rust_pending",
    }


def test_a_files_hosts_mark_holds_unless_a_test_has_its_own() -> None:
    source = (
        "import pytest\n"
        'pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("daemon")]\n'
        "def test_a(cluster): pass\n"
        '@pytest.mark.hosts("rust")\n'
        "def test_b(cluster): pass\n"
    )
    assert cm.off_node(source) == {"test_a": "hosts daemon"}


def test_nothing_of_an_unwired_file_is_on_the_node() -> None:
    assert cm.off_node("def test_a(): pass\nasync def test_b(cluster): pass\n") == {
        "test_a": "not wired",
        "test_b": "not wired",
    }


HOST_SCENARIO = """\
import pytest


async def test_on_the_shipped_hosts(cluster):
    pass


async def test_by_a_cluster_of_its_own(readme_cluster):
    pass


async def test_by_a_group(group):
    pass


@pytest.mark.hosts("embedded")
async def test_embedded_only(cluster):
    pass


@pytest.mark.hosts("daemon")
async def test_daemon_only(cluster):
    pass


@pytest.mark.hosts("browser")
async def test_on_another_host(cluster):
    pass


@pytest.mark.rust_pending("no such command")
async def test_pending(cluster):
    pass


def test_without_a_node():
    pass


async def test_not_listed(cluster):
    pass
"""


def test_a_scenario_about_a_host_is_on_the_node() -> None:
    """The daemon and the SDK's embedded agent both run the Rust node, so a
    scenario about a host itself runs on it, but for a pending one, one on
    neither of the two and one that starts no node."""
    listed = {
        "test_on_the_shipped_hosts",
        "test_by_a_cluster_of_its_own",
        "test_by_a_group",
        "test_embedded_only",
        "test_daemon_only",
        "test_on_another_host",
        "test_pending",
        "test_without_a_node",
    }
    off = {
        "test_on_another_host": "not wired",
        "test_pending": "not wired",
        "test_without_a_node": "not wired",
        "test_not_listed": "not wired",
    }
    assert cm.off_node(HOST_SCENARIO, listed.__contains__) == off
    whole_file = cm.off_node(HOST_SCENARIO, lambda _test: True)
    assert whole_file == {k: v for k, v in off.items() if k != "test_not_listed"}


def test_a_files_hosts_mark_holds_for_its_host_scenarios() -> None:
    source = (
        "import pytest\n"
        'pytestmark = pytest.mark.hosts("browser")\n'
        "def test_a(cluster): pass\n"
        '@pytest.mark.hosts("daemon")\n'
        "def test_b(cluster): pass\n"
    )
    assert cm.off_node(source, lambda _test: True) == {"test_a": "not wired"}


def test_the_host_scenarios_are_read_as_the_harness_lists_them(tmp_path: Path) -> None:
    source = tmp_path / cm.PYTHON_NODES
    source.parent.mkdir(parents=True)
    source.write_text(
        "HOST_SCENARIOS: Mapping[str, tuple[str, ...] | None] = {\n"
        '    "api": ("test_run",),\n    "headless": None,\n}\n',
        encoding="utf-8",
    )
    assert cm.host_scenarios(tmp_path) == {"api": ("test_run",), "headless": None}
    source.write_text("OTHER = {}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="HOST_SCENARIOS"):
        cm.host_scenarios(tmp_path)
    committed = cm.host_scenarios()
    assert committed["headless"] is None
    assert "test_daemon_run_serves_until_signalled" in committed["api"]


def _mapped(*tests: str) -> dict[str, str]:
    return dict.fromkeys(tests, "not wired")


def test_the_harness_map_is_written_by_area_and_checks(tmp_path: Path) -> None:
    tests = _mapped("test_floor.py::test_one", "test_mcp.py::test_two")
    cm.write_harness(tests, {}, {}, out=tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["groups.toml", "mcp.toml"]
    files = cm.load_harness(tmp_path)
    assert files["groups"]["test_floor.py::test_one"]["why"] == "not wired"
    assert cm.harness_problems(files, tests, {}, {}) == []


def test_a_test_that_isnt_mapped_is_unreviewed_and_fails_nothing(tmp_path: Path) -> None:
    tests = _mapped("test_floor.py::test_one", "test_mcp.py::test_two")
    cm.write_harness(tests, {}, {}, out=tmp_path)
    files = cm.load_harness(tmp_path)
    added = tests | _mapped("test_new.py::test_x")
    assert cm.harness_problems(files, added, {}, {}) == []
    listed = cm.harness_entries(files)
    assert cm.unlisted(listed, added) == ["test_new.py::test_x: not in the map, so unreviewed"]
    assert cm.counts(cm.current(listed, added))["unreviewed"] == 3


def test_an_entry_of_a_test_that_is_gone_fails_nothing(tmp_path: Path) -> None:
    tests = _mapped("test_floor.py::test_one", "test_mcp.py::test_two")
    cm.write_harness(tests, {}, {}, out=tmp_path)
    files = cm.load_harness(tmp_path)
    files["groups"]["test_floor.py::test_one"] |= {
        "status": "covered",
        "covered_by": ["runtime/src/a.rs::gone"],
    }
    left = _mapped("test_mcp.py::test_two")
    assert cm.harness_problems(files, left, {}, {}) == []
    assert cm.unlisted(cm.harness_entries(files), left) == [
        "test_floor.py::test_one: no longer needs an entry"
    ]


def test_cover_that_names_no_test_fails(tmp_path: Path) -> None:
    tests = _mapped("test_floor.py::test_one")
    cm.write_harness(tests, {}, {}, out=tmp_path)
    files = cm.load_harness(tmp_path)
    files["groups"]["test_floor.py::test_one"] |= {
        "status": "covered",
        "covered_by": ["runtime/src/a.rs::gone"],
    }
    (found,) = cm.harness_problems(files, tests, {}, {})
    assert "isn't a Rust test" in found


def test_an_entry_in_two_files_fails(tmp_path: Path) -> None:
    tests = _mapped("test_floor.py::test_one")
    cm.write_harness(tests, {}, {}, out=tmp_path)
    files = cm.load_harness(tmp_path)
    (found,) = cm.harness_problems(files | {"mcp": files["groups"]}, tests, {}, {})
    assert found == "test_floor.py::test_one: in groups.toml and mcp.toml"


def test_a_file_with_no_area_is_written_unsorted(tmp_path: Path) -> None:
    cm.write_harness(_mapped("test_new.py::test_x"), {}, {}, out=tmp_path)
    assert [p.name for p in tmp_path.iterdir()] == ["unsorted.toml"]


def test_strict_demands_that_nothing_is_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """One entry of the committed map unreviewed again is enough."""
    text = cm.OUT.read_text(encoding="utf-8")
    one = tmp_path / "map.toml"
    one.write_text(text.replace('status = "covered"', 'status = "unreviewed"', 1))
    monkeypatch.setattr(cm, "OUT", one)
    assert cm.main(["--strict"]) == 1
    assert "still unreviewed or a gap" in capsys.readouterr().err


def test_a_scenario_off_the_node_covers_nothing(tmp_path: Path) -> None:
    tests = _mapped("test_floor.py::test_one", "test_floor.py::test_two")
    harness = {f"harness/tests/{t}": set() for t in [*tests, "test_floor.py::test_on_the_node"]}
    cm.write_harness(tests, {}, {}, out=tmp_path)
    files = cm.load_harness(tmp_path)
    entry = files["groups"]["test_floor.py::test_one"]
    entry["status"] = "covered"
    entry["covered_by"] = ["harness/tests/test_floor.py::test_on_the_node"]
    assert cm.harness_problems(files, tests, {}, harness) == []
    entry["covered_by"] = ["harness/tests/test_floor.py::test_two"]
    (found,) = cm.harness_problems(files, tests, {}, harness)
    assert "isn't a Rust test" in found


def test_writing_the_harness_map_again_keeps_the_review(tmp_path: Path) -> None:
    tests = _mapped("test_floor.py::test_one")
    cm.write_harness(tests, {}, {}, out=tmp_path)
    files = cm.load_harness(tmp_path)
    files["groups"]["test_floor.py::test_one"] |= {"status": "gap", "note": "show it"}
    cm.write_harness(tests, files, {}, out=tmp_path)
    kept = cm.load_harness(tmp_path)["groups"]["test_floor.py::test_one"]
    assert (kept["status"], kept["note"]) == ("gap", "show it")
    cm.write_harness({}, cm.load_harness(tmp_path), {}, out=tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_the_committed_harness_files_write_back_as_they_read() -> None:
    for area, entries in cm.load_harness().items():
        text = cm.render(entries, cm.HARNESS_HEADER.format(area=area), why="why")
        assert tomllib.loads(text) == entries
