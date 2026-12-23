"""Check that `testdata/MANIFEST.json` and the test suites agree.

An entry is either in the manifest's `files` or in a sidecar of its own,
`testdata/manifest.d/<the data file's path>`, holding the same object. A new
data file takes a sidecar, so that two changes that each add one don't edit
the same lines.

Fails when:

* a file in `testdata/` has no entry (or an entry has no file),
* a file has an entry both in the manifest and in a sidecar,
* a sidecar isn't one entry's JSON object, or something else is in
  `manifest.d/` (its README apart),
* an entry declares no suites or an unknown suite,
* a declared suite has no test source that mentions the file name
  (Rust: any `.rs` file; Python: any `test_*.py` or `conftest.py`).

A file a script writes says so, `"generated_by": [script]` or `[script, sections]`, with
a script from `GENERATORS` below and its section directory. The file must be among the
names of the script's own list of its files (loaded from a module with no imports of the
runtime), and its Python reference is then a test that mentions the script by name,
rather than the file's name. Only a script with a test that holds its files to the
entries that name it (`daemon/tests/test_runtime_vectors.py`) can be listed.

A file whose expected values its Rust test writes says `"written_by": <that test>`: a
test in `runtime/tests/` that names the file and hands it to `replay::check`. A file that
nothing writes any more says `"frozen": <its SHA-256>`, so that a change made by hand
stands out. A file has at most one of the three.

usage: check_manifest.py [ROOT]            (default: the repository root)
       check_manifest.py --freeze NAME...  (mark data files as frozen, as they are now)
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

SUITES = ("rust", "python")
MANIFEST = "MANIFEST.json"
SIDECARS = "manifest.d"
SIDECAR_README = "README.md"
_SKIP_DIRS = frozenset({".git", ".venv", "target", "node_modules", "testdata", "__pycache__"})


def _is_source(suite: str, name: str) -> bool:
    if suite == "rust":
        return name.endswith(".rs")
    return name.endswith(".py") and (name.startswith("test_") or name == "conftest.py")


def _walk_sources(root: Path, suite: str) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        found.extend(Path(dirpath, n) for n in filenames if _is_source(suite, n))
    return found


def _references(texts: dict[str, list[str]], root: Path, suite: str, name: str) -> bool:
    """Whether a test source of ``suite`` mentions ``name``. The sources of a suite are
    walked and read once per check (``texts``), not once per file listed: the walk of the
    whole repository took most of the check's time."""
    if suite not in texts:
        texts[suite] = [p.read_text(encoding="utf-8") for p in _walk_sources(root, suite)]
    return any(name in text for text in texts[suite])


# Each script that writes data files: the module that lists the files it writes
# (`output_names(sections)`, without the script's own imports) and the directory of
# its section modules.
GENERATORS = {
    "scripts/gen_runtime_vectors.py": (
        "scripts/runtime_vector_names.py",
        "scripts/runtime_vector_sections",
    ),
    # No sections: its entries name the script alone.
    "scripts/gen_send_vectors.py": ("scripts/send_vector_names.py", "scripts/send_vector_sections"),
}


def _written(root: Path, script: str) -> set[str]:
    """The files the generator ``script`` writes, from its module that lists them."""
    names_module, sections = GENERATORS[script]
    spec = importlib.util.spec_from_file_location("check_manifest_generator", root / names_module)
    if spec is None or spec.loader is None:
        raise ImportError(names_module)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return set(module.output_names(root / sections))


def _generator(
    root: Path, name: str, paths: object, writes: dict[str, set[str] | Exception]
) -> tuple[str | None, list[str]]:
    """The script that writes ``name`` (its file name) and what is wrong with the
    entry's ``generated_by``: a listed generator and its sections, whose list of
    files has this one. What a generator writes is worked out once per check
    (``writes``): it parses every section module, and doing that for each of the
    entries was most of the check's time."""
    if (
        not isinstance(paths, list)
        or not 1 <= len(paths) <= 2  # noqa: PLR2004 - the script and its sections
        or not all(isinstance(p, str) for p in paths)
        or paths[0] not in GENERATORS
        or paths[1:] not in ([], [GENERATORS[paths[0]][1]])
    ):
        listed = ", ".join(f"[{s!r}, {d[1]!r}]" for s, d in GENERATORS.items())
        return None, [f"{name}: 'generated_by' must be one of {listed} (or the script alone)"]
    script = paths[0]
    names_module = GENERATORS[script][0]
    if script not in writes:
        try:
            writes[script] = _written(root, script)
        except Exception as exc:
            writes[script] = exc
    written = writes[script]
    if isinstance(written, Exception):
        return Path(script).name, [f"{name}: {names_module} can't list the files: {written!r}"]
    if Path(name).name not in written:
        return Path(script).name, [f"{name}: {script} doesn't write it"]
    return Path(script).name, []


# Where a test that writes a file is, and what it calls to do it.
WRITERS = re.compile(r"runtime/tests/\w+\.rs")
WRITES = "replay::check("
# Who writes a file: an entry says at most one of them.
KINDS = ("frozen", "generated_by", "written_by")


def _digest(testdata: Path, name: str) -> str:
    return hashlib.sha256((testdata / name).read_bytes()).hexdigest()


def _kind(root: Path, name: str, entry: dict[str, object]) -> list[str]:
    """What is wrong with who the entry says writes the file, its generator apart."""
    kinds = [k for k in KINDS if k in entry]
    if len(kinds) > 1:
        return [f"{name}: only one of {', '.join(map(repr, kinds))} can hold"]
    if kinds == ["frozen"]:
        digest = _digest(root / "testdata", name)
        if entry["frozen"] != digest:
            return [
                f"{name}: frozen, and not as it was recorded: nothing writes this file any "
                "more, so undo the change, or have its Rust test write it (TESTING.md)"
            ]
    if kinds == ["written_by"]:
        writer = entry["written_by"]
        text = ""
        if isinstance(writer, str) and WRITERS.fullmatch(writer) and (root / writer).is_file():
            text = (root / writer).read_text(encoding="utf-8")
        if Path(name).name not in text or WRITES not in text:
            return [
                f"{name}: 'written_by' must name a test in runtime/tests that hands the file "
                f"to {WRITES}...)"
            ]
    return []


def _sidecars(testdata: Path) -> tuple[dict[str, object], list[str]]:
    """The entries kept one to a file under ``manifest.d/``, and what is wrong
    there."""
    entries: dict[str, object] = {}
    problems: list[str] = []
    base = testdata / SIDECARS
    for path in sorted(p for p in base.rglob("*") if p.is_file() or p.is_symlink()):
        name = path.relative_to(base).as_posix()
        if name == SIDECAR_README:
            continue
        where = f"{SIDECARS}/{name}"
        if path.suffix != ".json" or path.is_symlink():
            problems.append(f"{where}: not a sidecar (a .json file named as its data file)")
            continue
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            problems.append(f"{where} is malformed: {exc!r}")
            continue
        if not isinstance(entry, dict):
            problems.append(f"{where} is malformed: not an object")
            continue
        entries[name] = entry
    return entries, problems


def check(root: Path) -> list[str]:
    """Return a list of problems (empty when the manifest is consistent)."""
    testdata = root / "testdata"
    manifest_path = testdata / MANIFEST
    if not manifest_path.is_file():
        return [f"{manifest_path} is missing"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entries = dict(manifest["files"])
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        return [f"{MANIFEST} is malformed: {exc!r}"]

    sidecars, problems = _sidecars(testdata)
    problems.extend(
        f"{name}: listed both in {MANIFEST} and in {SIDECARS}/{name}"
        for name in sorted(entries.keys() & sidecars.keys())
    )
    listed_in = {name: MANIFEST for name in entries}
    listed_in |= {name: f"{SIDECARS}/{name}" for name in sidecars if name not in entries}
    entries = sidecars | entries
    on_disk = {
        p.relative_to(testdata).as_posix()
        for p in testdata.rglob("*")
        if p.is_file() and p != manifest_path and testdata / SIDECARS not in p.parents
    }
    problems.extend(
        f"{name}: in testdata/ but not listed in {MANIFEST} or {SIDECARS}/"
        for name in sorted(on_disk - entries.keys())
    )
    problems.extend(
        f"{name}: listed in {listed_in[name]} but missing from testdata/"
        for name in sorted(entries.keys() - on_disk)
    )

    texts: dict[str, list[str]] = {}
    writes: dict[str, set[str] | Exception] = {}
    for name, entry in sorted(entries.items()):
        if not isinstance(entry, dict):
            problems.append(f"{name}: its entry isn't an object")
            continue
        suites = entry.get("suites")
        if not isinstance(suites, list) or not suites:
            problems.append(f"{name}: 'suites' must be a non-empty list")
            continue
        if name in on_disk:
            problems.extend(_kind(root, name, entry))
        script = None
        if "generated_by" in entry and "frozen" not in entry:
            script, bad = _generator(root, name, entry["generated_by"], writes)
            problems.extend(bad)
            if script is None:  # no generator to hold it to
                continue
        for suite in suites:
            if suite not in SUITES:
                problems.append(f"{name}: unknown suite {suite!r} (expected one of {SUITES})")
            elif name in on_disk:
                # A generated file's Python test is the one that loads its script.
                needle = script if script is not None and suite == "python" else Path(name).name
                if not _references(texts, root, suite, needle):
                    problems.append(f"{name}: no {suite} test references it")
    return problems


def _entry_text(entry: dict[str, object], indent: str) -> str:
    """An entry as the files lay it out: a member to a line, its lists on theirs."""
    members = (f"{indent}  {json.dumps(k)}: {_dumps(v)}" for k, v in entry.items())
    return "{\n" + ",\n".join(members) + f"\n{indent}}}"


def _dumps(value: object) -> str:
    return json.dumps(value, ensure_ascii=False)


def freeze(root: Path, names: list[str]) -> None:
    """Mark the data files ``names`` as frozen with the content they have now. Their
    generator goes from the entry, and so does a suite with no test that reads the file."""
    testdata = root / "testdata"
    manifest = testdata / MANIFEST
    text = manifest.read_text(encoding="utf-8")
    listed = json.loads(text)["files"]
    texts: dict[str, list[str]] = {}
    for name in names:
        sidecar = testdata / SIDECARS / name
        if name not in listed and not sidecar.is_file():
            raise SystemExit(f"check_manifest: {name} has no entry")
        old = listed[name] if name in listed else json.loads(sidecar.read_text(encoding="utf-8"))
        entry = {k: v for k, v in old.items() if k not in KINDS}
        entry["suites"] = [
            s for s in entry["suites"] if _references(texts, root, s, Path(name).name)
        ]
        entry["frozen"] = _digest(testdata, name)
        if name not in listed:
            sidecar.write_text(_entry_text(entry, "") + "\n", encoding="utf-8")
            continue
        start = text.index("{", text.index(f"{json.dumps(name)}: {{"))
        _, length = json.JSONDecoder().raw_decode(text[start:])
        text = text[:start] + _entry_text(entry, "    ") + text[start + length :]
    manifest.write_text(text, encoding="utf-8")


def main(argv: list[str]) -> int:
    if argv[:1] == ["--freeze"]:
        freeze(Path(__file__).resolve().parent.parent, argv[1:])
        return 0
    root = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent
    problems = check(root)
    for problem in problems:
        print(f"check_manifest: {problem}", file=sys.stderr)
    if not problems:
        print("check_manifest: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
