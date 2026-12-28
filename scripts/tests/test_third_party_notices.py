"""The licence texts of the code compiled into the browser module: what is
missing fails the build and is named (scripts/third_party_notices.py)."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "third_party_notices", Path(__file__).resolve().parents[1] / "third_party_notices.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["third_party_notices"] = module
    spec.loader.exec_module(module)
    return module


notices = _load()
MIT = "Copyright (c) A. Writer\n\nPermission is hereby granted, free of charge, to any person"
APACHE = "Apache License\n    Version 2.0, January 2004"
MPL = "Mozilla Public License Version 2.0"
POLICY = notices.Policy(
    {
        "licenses": {
            "allow": ["MIT", "Apache-2.0", "BSD-3-Clause"],
            "exceptions": [{"crate": "shared", "allow": ["MPL-2.0", "blessing"]}],
        }
    }
)


def _crate(
    tmp: Path, name: str, licence: str, files: dict[str, str], *, linked: bool = True
) -> Any:
    folder = tmp / f"{name}-1.0.0"
    for path, text in files.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text(text, encoding="utf-8")
    folder.mkdir(exist_ok=True)
    return notices.Crate(name, "1.0.0", licence, folder, linked)


def _entries(
    tmp: Path, crates: list[Any], **records: list[dict[str, Any]]
) -> tuple[list[Any], list[str]]:
    return notices.entries(crates, notices.Records(records, tmp, ["ours"]), POLICY, APACHE)


def test_a_crates_own_files_are_its_texts(tmp_path: Path) -> None:
    files = {"LICENSE-MIT": MIT, "NOTICE": "Made by A.", "src/lib.rs": "", "README.md": "no"}
    found, problems = _entries(tmp_path, [_crate(tmp_path, "one", "MIT", files)])
    assert problems == []
    assert [(e.name, e.licence, e.texts) for e in found] == [
        ("one 1.0.0", "MIT", [MIT, "Made by A."])
    ]


def test_a_folder_of_texts_is_read(tmp_path: Path) -> None:
    files = {"LICENSES/MIT.txt": MIT, "LICENSES/Apache-2.0.txt": APACHE}
    found, problems = _entries(tmp_path, [_crate(tmp_path, "one", "MIT AND Apache-2.0", files)])
    assert (found[0].texts, problems) == ([APACHE, MIT], [])


def test_a_crate_without_a_text_is_named(tmp_path: Path) -> None:
    crates = [
        _crate(tmp_path, "bare", "MIT", {}),
        # A file that is there but isn't the licence that the crate names.
        _crate(tmp_path, "other", "MIT AND BSD-3-Clause", {"LICENSE": MIT}),
    ]
    _, problems = _entries(tmp_path, crates)
    assert problems == [
        "bare 1.0.0: the text of 'MIT' is missing",
        "other 1.0.0: the text of 'MIT AND BSD-3-Clause' is missing",
    ]


def test_an_apache_crate_without_a_text_gets_the_projects_copy(tmp_path: Path) -> None:
    crates = [
        _crate(tmp_path, "one", "Apache-2.0", {"NOTICE": "Made by A."}),
        _crate(tmp_path, "two", "MIT OR Apache-2.0", {}),
        # It has one of the two already.
        _crate(tmp_path, "three", "MIT OR Apache-2.0", {"LICENSE": MIT}),
    ]
    found, problems = _entries(tmp_path, crates)
    assert problems == []
    assert {e.name.split()[0]: e.texts for e in found} == {
        "one": ["Made by A.", APACHE],
        "two": [APACHE],
        "three": [MIT],
    }


def test_a_recorded_text_counts_for_the_version_it_names(tmp_path: Path) -> None:
    (tmp_path / "bare.txt").write_text(MIT, encoding="utf-8")
    crates = [_crate(tmp_path, "bare", "MIT", {})]
    row = {"crates": ["bare 1.0.0"], "file": "bare.txt"}
    found, problems = _entries(tmp_path, crates, text=[row])
    assert (found[0].texts, problems) == ([MIT], [])
    known = notices.Records({"text": [row | {"packages": ["ours"]}]}, tmp_path, ["ours", "theirs"])
    assert notices.entries(crates, known, POLICY, APACHE)[1] == []
    for other in ({"crates": ["bare 0.9.0"]}, {"packages": ["theirs"]}):
        _, problems = _entries(tmp_path, crates, text=[row | other])
        assert problems == ["bare 1.0.0: the text of 'MIT' is missing"]


def test_a_record_for_what_is_gone_is_named(tmp_path: Path) -> None:
    rows = {
        "text": [{"crates": ["bare 1.0.0", "bare 0.9.0"], "file": "bare.txt"}],
        "not_compiled": [{"crates": ["bare", "gone"], "why": "x"}],
        "library": [{"crates": ["debug 1.0.0", "debug 0.9.0"], "file": "debug.txt"}],
    }
    known = notices.Records(rows, tmp_path, ["ours"])
    assert known.stale({("bare", "1.0.0")}, {"debug 1.0.0"}) == [
        "[[text]] bare 0.9.0: nothing uses this record",
        "[[not_compiled]] gone: nothing uses this record",
        "[[library]] debug 0.9.0: nothing uses this record",
    ]


def test_a_licence_that_the_policy_refuses_is_named(tmp_path: Path) -> None:
    crates = [
        _crate(tmp_path, "copyleft", "GPL-3.0-only", {"LICENSE": "GNU GENERAL PUBLIC LICENSE"}),
        # Allowed for the crate `shared`, and for no other.
        _crate(tmp_path, "mine", "MPL-2.0", {"LICENSE": MPL}),
        _crate(tmp_path, "shared", "MPL-2.0", {"LICENSE": MPL}),
        _crate(tmp_path, "silent", "", {"LICENSE": MIT}),
    ]
    with pytest.raises(notices.NoticeError, match="not a licence expression"):
        _entries(tmp_path, crates)
    _, problems = _entries(tmp_path, crates[:3])
    assert problems == [
        "copyleft 1.0.0: 'GPL-3.0-only' isn't allowed by deny.toml",
        "mine 1.0.0: 'MPL-2.0' isn't allowed by deny.toml",
    ]


def test_c_code_that_nobody_recorded_is_named(tmp_path: Path) -> None:
    crates = [
        _crate(tmp_path, "linked", "MIT", {"LICENSE": MIT, "c/a.c": ""}),
        _crate(tmp_path, "builds", "MIT", {"LICENSE": MIT, "b.S": ""}, linked=False),
    ]
    found, problems = _entries(tmp_path, crates)
    assert [p.split(":")[0] for p in problems] == [
        "builds 1.0.0 has C code",
        "linked 1.0.0 has C code",
    ]
    # What only builds the module isn't in it.
    assert [e.name for e in found] == ["linked 1.0.0"]
    idle = [{"crates": ["linked", "builds"], "why": "a test of theirs"}]
    assert _entries(tmp_path, crates, not_compiled=idle)[1] == []


def test_c_code_that_is_compiled_in_brings_its_texts(tmp_path: Path) -> None:
    crates = [
        _crate(tmp_path, "linked", "MIT", {"LICENSE": MIT, "c/a.c": ""}),
        _crate(
            tmp_path,
            "shared",
            "MIT AND blessing",
            {"LICENSE": "ours", "c/a.c": "", "c/LICENSE": MIT},
            linked=False,
        ),
    ]
    (tmp_path / "part.txt").write_text(MIT.replace("A.", "B."), encoding="utf-8")
    part = {"crates": ["linked 1.0.0"], "name": "libc", "licence": "MIT", "file": "part.txt"}
    source = {"crates": ["shared 1.0.0"], "files": ["c/LICENSE"]}
    found, problems = _entries(tmp_path, crates, part=[part], source=[source])
    assert problems == []
    assert {e.name: e.texts for e in found} == {
        "linked 1.0.0": [MIT],
        "libc, in linked 1.0.0": [MIT.replace("A.", "B.")],
        "shared 1.0.0": ["ours", MIT],
    }
    _, problems = _entries(
        tmp_path, crates, part=[part | {"licence": "BSD-3-Clause"}], source=[source]
    )
    assert problems == ["libc in linked 1.0.0: the text of 'BSD-3-Clause' is missing"]


@pytest.mark.parametrize(
    ("expression", "ok"),
    [
        ("MIT", True),
        ("GPL-3.0-only", False),
        ("GPL-3.0-only OR MIT", True),
        ("GPL-3.0-only/MIT", True),
        ("GPL-3.0-only AND MIT", False),
        # AND binds more tightly than OR.
        ("MIT OR GPL-3.0-only AND GPL-2.0-only", True),
        ("(MIT OR GPL-3.0-only) AND GPL-2.0-only", False),
        ("(MIT OR GPL-3.0-only) AND Apache-2.0", True),
        # An exception is part of the licence's name.
        ("Apache-2.0 WITH LLVM-exception", False),
        ("Apache-2.0 WITH LLVM-exception OR MIT", True),
    ],
)
def test_an_expression_is_read_as_spdx_means_it(expression: str, ok: bool) -> None:
    assert notices.satisfied(expression, {"MIT", "Apache-2.0"}.__contains__) is ok


@pytest.mark.parametrize("expression", ["", "MIT OR", "(MIT", "MIT)", "MIT Apache-2.0", "AND MIT"])
def test_what_is_no_expression_is_refused(expression: str) -> None:
    with pytest.raises(notices.NoticeError, match="not a licence expression"):
        notices.satisfied(expression, {"MIT"}.__contains__)


def _toolchain(tmp: Path, libraries: list[str], crates: str) -> Path:
    doc, lib = tmp / "share/doc/rust", tmp / "lib/rustlib/wasm/lib"
    (doc / "licenses").mkdir(parents=True)
    lib.mkdir(parents=True)
    for name in libraries:
        (lib / f"lib{name}-0123abcd.rlib").touch()
    (doc / "licenses/MIT.txt").write_text(MIT, encoding="utf-8")
    (doc / "COPYRIGHT-library.html").write_text(
        "<p><b>License:</b> MIT</p><p><b>Copyright:</b> The Rust Developers</p>"
        f'<h2 id="out-of-tree-dependencies">Others</h2>{crates}',
        encoding="utf-8",
    )
    return tmp


def _notice(title: str, text: str) -> str:
    return (
        f"<h3>📦 {title}</h3><p><b>URL:</b> <a href='x'>https://example.org/{title}</a></p>"
        f"<p><b>License:</b> MIT</p>{text}"
    )


def test_the_standard_library_is_the_targets_own(tmp_path: Path) -> None:
    root = _toolchain(
        tmp_path,
        ["std", "core", "two_words"],
        _notice("two-words-1.2.0", "<pre>\nit&#39;s B&#38;C\n</pre>")
        + _notice("windows-9.0.0", "<pre>another platform's</pre>"),
    )
    known = notices.Records({}, tmp_path, ["ours"])
    found, problems, left_out = notices.standard_library(root, "wasm", known)
    assert (problems, left_out) == ([], set())
    assert [(e.name, e.texts) for e in found] == [
        ("Rust's standard library", ["Copyright: The Rust Developers", MIT]),
        ("two-words 1.2.0, in Rust's standard library", ["it's B&C"]),
    ]


def test_what_the_toolchains_notices_leave_out_is_named(tmp_path: Path) -> None:
    root = _toolchain(tmp_path, ["std", "new_one", "empty"], _notice("empty-1.0.0", ""))
    library = next((root / "lib/rustlib/wasm/lib").glob("libnew_one-*"))
    empty = "the toolchain has no text for empty-1.0.0, of its standard library"
    no_notice = "of Rust's standard library, isn't in the toolchain's notices"

    known = notices.Records({}, tmp_path, ["ours"])
    _, problems, _ = notices.standard_library(root, "wasm", known)
    assert problems == [empty, f"new_one of an unknown version, {no_notice}"]

    # Its version is in the paths that the library was built with.
    library.with_suffix(".rmeta").write_bytes(b"\0/registry/src/new_one-1.2.3/src/lib.rs\0")
    _, problems, left_out = notices.standard_library(root, "wasm", known)
    assert (problems, left_out) == ([empty, f"new_one 1.2.3, {no_notice}"], {"new_one 1.2.3"})

    (tmp_path / "new.txt").write_text(MIT, encoding="utf-8")
    row = {"crates": ["new_one 1.2.3"], "licence": "MIT", "file": "new.txt"}
    known = notices.Records({"library": [row]}, tmp_path, ["ours"])
    found, problems, _ = notices.standard_library(root, "wasm", known)
    assert problems == [empty]
    assert (found[-1].name, found[-1].texts) == ("new_one 1.2.3, in Rust's standard library", [MIT])


def test_a_toolchain_without_its_notices_or_the_target_is_refused(tmp_path: Path) -> None:
    known = notices.Records({}, tmp_path, ["ours"])
    with pytest.raises(notices.NoticeError, match="the toolchain has no"):
        notices.standard_library(tmp_path, "wasm", known)
    root = _toolchain(tmp_path, ["std"], _notice("a-1.0.0", ""))
    with pytest.raises(notices.NoticeError, match="no standard library for other"):
        notices.standard_library(root, "other", known)
    page = root / "share/doc/rust/COPYRIGHT-library.html"
    page.write_text("<p>nothing that it knows</p>", encoding="utf-8")
    with pytest.raises(notices.NoticeError, match="another form"):
        notices.standard_library(root, "wasm", known)


def test_the_source_of_mpl_code_is_pointed_out() -> None:
    mine = notices.Entry("mine 1.0.0", "MIT", "https://example.org/mine", [MIT])
    shared = notices.Entry("shared 1.0.0", "MPL-2.0", "https://example.org/shared", [MPL])
    assert "Mozilla" not in notices.render("the module", [mine])
    note = notices.render("the module", [mine, shared]).partition("mine 1.0.0")[0]
    assert "Mozilla Public License 2.0" in note
    assert "https://example.org/shared (shared 1.0.0)" in note


def test_every_piece_is_listed_and_an_equal_text_is_there_once() -> None:
    one = notices.Entry("one 1.0.0", "MIT", "https://example.org/one", [MIT])
    two = notices.Entry("two 2.0.0", "MIT", "https://example.org/two", [f"  {MIT}\n", "Made by B."])
    page = notices.render("the module", [one, two])
    assert page.count("Permission is hereby granted") == 1
    listed, _, texts = page.partition(notices.RULE)
    for entry in (one, two):
        assert f"{entry.name}\n    MIT\n    {entry.where}\n" in listed
    assert texts.startswith(f"\none 1.0.0\ntwo 2.0.0\n{notices.RULE}\n\n{MIT}\n")
    assert page == notices.render("the module", [one, two])
