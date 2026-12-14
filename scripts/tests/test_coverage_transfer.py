import importlib.util
import json
import sys
import tomllib
from pathlib import Path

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
        "test_k.py::test_new: not mapped (just coverage-map --write)",
        "test_k.py::test_extra: no longer python_internal (just coverage-map --write)",
        "test_k.py::test_empty: covered by nothing",
        "test_k.py::test_missing: runtime/src/knocks.rs::gone isn't a Rust test, a harness "
        "scenario or a testdata case",
        "test_k.py::test_missing: testdata/knock-doors.json#open_door isn't a Rust test, a "
        "harness scenario or a testdata case",
        "test_k.py::test_gap: gap without a note",
        "test_k.py::test_cli: rewrite without a note",
        "test_k.py::test_odd: unknown status 'done'",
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
