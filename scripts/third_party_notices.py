#!/usr/bin/env python3
"""Write the licence texts of the third-party code compiled into a crate.

usage: third_party_notices.py <package>[,<package>] <target> <records.toml> <out-file>

Covered are the crates that `cargo tree` lists for the workspace's package on
the target, in the versions of Cargo.lock, C code that a crate brings, and
Rust's standard library, whose notices the toolchain carries. Several packages
count as one `cargo build` of them links them. A crate's texts are the files
beside its Cargo.toml. What they don't say is in the records:

[[text]]           a crate that ships no text, and the file that has it
[[part]]           other people's code inside a crate, with its text
[[source]]         a build dependency whose C code is compiled in, and its texts
[[not_compiled]]   a crate whose C code isn't compiled in, and why
[[library]]        a part of the standard library that the toolchain's notices
                   leave out, with its text

All but [[not_compiled]] name the version, so an update asks for another look.
A record with `packages` is for builds of these alone.
The policy is `[licenses]` in deny.toml. It fails, and names the crate, when
the texts found don't satisfy a crate's licence with licences the policy
allows, when a crate has C code that no record speaks of, when the toolchain's
notices leave out a part of the standard library, and when a record is for a
version that Cargo.lock or the toolchain no longer has.
"""

from __future__ import annotations

import html
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ARGS = 5
TEXT_FILE = re.compile(r"^(licen[cs]e|copying|unlicense|notice|copyright)", re.IGNORECASE)
C_CODE = {".a", ".c", ".cc", ".cpp", ".s"}
# Words that only the text of that licence has.
MARKS = {
    "Apache-2.0": "apache license version 2.0",
    "Apache-2.0 WITH LLVM-exception": "llvm exceptions to the apache 2.0 license",
    "BSD-2-Clause": "redistribution and use in source and binary forms",
    "BSD-3-Clause": "redistribution and use in source and binary forms",
    "ISC": "permission to use, copy, modify, and",
    "MIT": "permission is hereby granted, free of charge",
    "MPL-2.0": "mozilla public license version 2.0",
    "Unicode-3.0": "unicode license v3",
    "WTFPL": "do what the fuck you want to public license",
    "Zlib": "this software is provided 'as-is'",
}
# SQLite's dedication to the public domain: there is no text to pass on.
PUBLIC_DOMAIN = {"blessing"}
# The libraries of the standard library that Rust's own repository holds. Its
# notices name the others one by one.
IN_RUSTS_TREE = {
    *("alloc", "compiler-builtins", "core", "panic-abort", "panic-unwind", "proc-macro"),
    *("rustc-std-workspace-alloc", "rustc-std-workspace-core", "rustc-std-workspace-std"),
    *("profiler-builtins", "std", "std-detect", "sysroot", "test", "unwind"),
}
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
RULE = "=" * 78


class NoticeError(Exception):
    """Something to look at before the code may be passed on."""


@dataclass
class Crate:
    name: str
    version: str
    licence: str
    folder: Path
    linked: bool = True

    @property
    def title(self) -> str:
        return f"{self.name} {self.version}"

    @property
    def has_c(self) -> bool:
        return any(p.suffix.lower() in C_CODE for p in self.folder.rglob("*"))


@dataclass
class Entry:
    """What the file says about one piece of code."""

    name: str
    licence: str
    where: str
    texts: list[str]


def satisfied(expression: str, has: Callable[[str], bool]) -> bool:
    """Whether the licences that `has` accepts satisfy an SPDX expression. The
    `/` of older crates means OR."""
    tokens = re.findall(r"\(|\)|[^\s()]+", expression.replace("/", " OR "))

    def either() -> bool:
        ok = both()
        while tokens and tokens[0] == "OR":
            tokens.pop(0)
            ok = both() or ok
        return ok

    def both() -> bool:
        ok = one()
        while tokens and tokens[0] == "AND":
            tokens.pop(0)
            ok = one() and ok
        return ok

    def one() -> bool:
        if not tokens or tokens[0] in {")", "AND", "OR", "WITH"}:
            raise NoticeError(f"not a licence expression: {expression!r}")
        word = tokens.pop(0)
        if word == "(":
            ok = either()
            if not tokens or tokens.pop(0) != ")":
                raise NoticeError(f"not a licence expression: {expression!r}")
            return ok
        if tokens[:1] == ["WITH"]:
            word = " ".join([word, *tokens[:2]])
            del tokens[:2]
        return has(word)

    ok = either()
    if tokens:
        raise NoticeError(f"not a licence expression: {expression!r}")
    return ok


def words(text: str) -> str:
    """`text` without the layout, to compare."""
    return " ".join(re.sub(r"[,]?\s+(?=version 2\.0)", " ", text.lower()).split())


def tidy(text: str) -> str:
    """`text` without spaces at the end of a line or empty lines around it."""
    return "\n".join(line.rstrip() for line in text.splitlines()).strip("\n")


def files_of(path: Path) -> list[Path]:
    """The file, or the files of a folder such as LICENSES/."""
    return sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]


def read(path: Path) -> str:
    return tidy(path.read_text(encoding="utf-8", errors="replace"))


class Policy:
    """`[licenses]` of deny.toml."""

    def __init__(self, data: dict[str, Any]) -> None:
        rules = data["licenses"]
        self.allow = set(rules["allow"])
        self.exceptions = {e["crate"]: set(e["allow"]) for e in rules.get("exceptions", [])}

    def allows(self, crate: str, licence: str) -> bool:
        return licence in self.allow or licence in self.exceptions.get(crate, ())


def unmet(crate: str, licence: str, texts: list[str], policy: Policy) -> str:
    """Why `texts` aren't enough for code under `licence`; empty if they are."""

    def allowed(one: str) -> bool:
        return one in PUBLIC_DOMAIN or policy.allows(crate, one)

    if not satisfied(licence, allowed):
        return f"{licence!r} isn't allowed by deny.toml"
    seen = [words(text) for text in texts]

    def has(one: str) -> bool:
        mark = MARKS.get(one)
        found = one in PUBLIC_DOMAIN or (mark is not None and any(mark in t for t in seen))
        return found and allowed(one)

    if not satisfied(licence, has):
        return f"the text of {licence!r} is missing"
    return ""


class Records:
    """The records that count for a build of `packages`."""

    def __init__(self, data: dict[str, Any], folder: Path, packages: list[str]) -> None:
        self.data, self.folder, self.packages = data, folder, set(packages)

    def of(self, kind: str, name: str) -> list[dict[str, Any]]:
        return [
            row
            for row in self.data.get(kind, [])
            if name in row["crates"] and self.packages & set(row.get("packages", self.packages))
        ]

    def stale(self, locked: set[tuple[str, str]], library: set[str]) -> list[str]:
        """The records for a crate or a version that isn't there any more."""
        names = {name for name, _ in locked}
        titles = {" ".join(one) for one in locked}
        there = {"not_compiled": names, "library": library}
        return [
            f"[[{kind}]] {name}: nothing uses this record"
            for kind, rows in self.data.items()
            for row in rows
            for name in row["crates"]
            if name not in there.get(kind, titles)
        ]

    def text(self, row: dict[str, Any]) -> str:
        return read(self.folder / row["file"])


def entries(
    crates: Iterable[Crate], records: Records, policy: Policy, apache: str
) -> tuple[list[Entry], list[str]]:
    """What to say of each crate, and the problems."""
    result: list[Entry] = []
    problems: list[str] = []
    for crate in sorted(crates, key=lambda c: (c.name, c.version)):
        sources = records.of("source", crate.title)
        parts = records.of("part", crate.title)
        idle = records.of("not_compiled", crate.name)
        if crate.has_c and not (sources or parts or idle):
            problems.append(
                f"{crate.title} has C code: record whose it is, or that it isn't compiled in"
            )
        if not (crate.linked or sources):
            continue
        named = sorted(p for p in crate.folder.iterdir() if TEXT_FILE.match(p.name))
        texts = [read(p) for one in named for p in files_of(one)]
        texts += [read(crate.folder / name) for row in sources for name in row["files"]]
        texts += [records.text(row) for row in records.of("text", crate.title)]
        # Apache-2.0 has no line of the author's own, so any copy will do.
        if unmet(crate.name, crate.licence, texts, policy) and not unmet(
            crate.name, crate.licence, [*texts, apache], policy
        ):
            texts.append(apache)
        why = unmet(crate.name, crate.licence, texts, policy)
        if why:
            problems.append(f"{crate.title}: {why}")
        where = f"https://crates.io/crates/{crate.name}/{crate.version}"
        result.append(Entry(crate.title, crate.licence, where, texts))
        for row in parts:
            text = records.text(row)
            why = unmet(crate.name, row["licence"], [text], policy)
            if why:
                problems.append(f"{row['name']} in {crate.title}: {why}")
            result.append(Entry(f"{row['name']}, in {crate.title}", row["licence"], where, [text]))
    return result, problems


def unnamed_version(library: Path, name: str) -> str:
    """The version of a crate in the standard library: its paths have it."""
    wanted = re.compile(rb"%b-(\d+\.\d+\.\d+)" % re.escape(name).encode())
    for file in (library, library.with_suffix(".rmeta")):
        if file.is_file() and (found := wanted.search(file.read_bytes())):
            return str(found[1], "ascii")
    return "of an unknown version"


def standard_library(
    sysroot: Path, target: str, records: Records
) -> tuple[list[Entry], list[str], set[str]]:
    """Rust's standard library for `target`, from the toolchain's notices: what
    to say of it, the problems, and what the notices leave out. They are for
    every platform, so the target's own libraries say which count."""
    folder = sysroot / "share" / "doc" / "rust"
    page = folder / "COPYRIGHT-library.html"
    if not page.is_file():
        raise NoticeError(f"the toolchain has no {page}")
    libraries = sysroot / "lib" / "rustlib" / target / "lib"
    built = {
        p.name.removeprefix("lib").rpartition("-")[0].replace("_", "-"): p
        for p in sorted(libraries.glob("lib*.rlib"))
    }
    if "std" not in built:
        raise NoticeError(f"the toolchain has no standard library for {target}")
    own, sep, others = page.read_text(encoding="utf-8").partition('<h2 id="out-of-tree-dep')
    crates = re.split(r"<h3>", others)[1:]

    def fields(part: str, name: str) -> list[str]:
        found = re.findall(rf"<b>{name}:</b>(.*?)</p>", part, re.DOTALL)
        plain = [html.unescape(re.sub(r"<[^>]+>", "", f)).strip() for f in found]
        return list(dict.fromkeys(" ".join(f.split()) for f in plain))

    licences = fields(own, "License")
    if not (sep and crates and licences):
        raise NoticeError(f"{page} has another form than the one this script reads")
    where = "https://github.com/rust-lang/rust"
    ids = {i for one in licences for i in re.findall(r"[\w.-]+-[\w.-]+|MIT|NCSA|ISC", one)}
    texts = ["\n".join(f"Copyright: {c}" for c in fields(own, "Copyright"))]
    for one in sorted(ids):
        file = folder / "licenses" / f"{one}.txt"
        if not file.is_file():
            raise NoticeError(
                f"the toolchain has no text of {one}, a licence of its standard library"
            )
        texts.append(read(file))
    result = [Entry("Rust's standard library", "; ".join(licences), where, texts)]
    problems: list[str] = []
    unnamed = set(built) - IN_RUSTS_TREE
    for part in crates:
        title = html.unescape(part.partition("</h3>")[0]).split()[-1]
        name, version = re.split(r"-(?=\d+\.)", title, maxsplit=1)
        if name.replace("_", "-") not in built:
            continue
        unnamed.discard(name.replace("_", "-"))
        texts = [tidy(html.unescape(t)) for t in re.findall(r"<pre>(.*?)</pre>", part, re.DOTALL)]
        if not any(texts):
            problems.append(f"the toolchain has no text for {title}, of its standard library")
        licence = " ".join(fields(part, "License"))
        url = " ".join(fields(part, "URL"))
        result.append(Entry(f"{name} {version}, in Rust's standard library", licence, url, texts))
    left_out: set[str] = set()
    for one in sorted(unnamed):
        name = built[one].name.removeprefix("lib").rpartition("-")[0]
        version = unnamed_version(built[one], name)
        left_out.add(f"{name} {version}")
        rows = records.of("library", f"{name} {version}")
        if not rows:
            problems.append(
                f"{name} {version}, of Rust's standard library, isn't in the toolchain's notices"
            )
        for row in rows:
            title = f"{name} {version}, in Rust's standard library"
            url = f"https://crates.io/crates/{name}/{version}"
            result.append(Entry(title, row["licence"], url, [records.text(row)]))
    return result, problems, left_out


def render(package: str, found: list[Entry]) -> str:
    """Every piece of code with its licence, then each text once with what it is for."""
    lines = [
        f"Third-party code compiled into {package}",
        "",
        "It is compiled from the sources at the addresses below, without changes. Where",
        "a licence offers a choice, one of the texts is enough. The texts follow the list.",
        "",
    ]
    if covered := [e for e in found if "MPL-2.0" in e.licence]:
        lines += [
            "The source code of these is under the Mozilla Public License 2.0, and to be had",
            "at:",
        ]
        lines += [*(f"    {e.where} ({e.name})" for e in covered), ""]
    lines += [f"{e.name}\n    {e.licence}\n    {e.where}" for e in found]
    texts: dict[str, tuple[str, list[str]]] = {}
    for entry in found:
        for text in entry.texts:
            _, names = texts.setdefault(" ".join(text.split()), (text, []))
            if entry.name not in names:
                names.append(entry.name)
    for text, names in texts.values():
        lines += ["", RULE, *names, RULE, "", text]
    return "\n".join(lines) + "\n"


def run(*command: str) -> str:
    done = subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True)  # noqa: S603
    return done.stdout


def compiled(packages: list[str], target: str) -> list[Crate]:
    """The third-party crates that a build of `packages` links, and those that
    build scripts use."""

    def tree(edges: str) -> set[tuple[str, str]]:
        out = run(
            *("cargo", "tree", "--locked", "--target", target),
            *(word for package in packages for word in ("--package", package)),
            *("--edges", edges, "--prefix", "none", "--format", "{p}"),
        )
        rows = (line.split() for line in out.splitlines() if line.strip())
        return {(row[0], row[1].removeprefix("v")) for row in rows}

    linked = tree("normal,no-proc-macro")
    wanted = linked | tree("normal,build,no-proc-macro")
    data = json.loads(
        run("cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target)
    )
    found = {(p["name"], p["version"]): p for p in data["packages"]}
    if missing := wanted - set(found):
        raise NoticeError(f"cargo metadata doesn't have {sorted(missing)}")
    for name, version in wanted:
        source = found[name, version]["source"]
        if source not in {None, CRATES_IO}:
            raise NoticeError(f"{name} {version} comes from {source}: say where its source is")
    return [
        Crate(
            *key,
            licence=found[key]["license"] or "",
            folder=Path(found[key]["manifest_path"]).parent,
            linked=key in linked,
        )
        for key in sorted(wanted)
        # The workspace's own crates are under the project's licence.
        if found[key]["source"] is not None
    ]


def main(argv: list[str]) -> int:
    if len(argv) != ARGS:
        print(__doc__, file=sys.stderr)
        return 2
    names, target, records, out = argv[1:]
    packages = names.split(",")
    package = " and ".join(packages)
    path = Path(records)
    known = Records(tomllib.loads(path.read_text(encoding="utf-8")), path.parent, packages)
    policy = Policy(tomllib.loads((ROOT / "deny.toml").read_text(encoding="utf-8")))
    try:
        found, problems = entries(compiled(packages, target), known, policy, read(ROOT / "LICENSE"))
        sysroot = Path(run("rustc", "--print", "sysroot").strip())
        library, more, left_out = standard_library(sysroot, target, known)
        lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        locked = {(one["name"], one["version"]) for one in lock["package"]}
        problems += more + known.stale(locked, left_out)
        if problems:
            raise NoticeError("\n".join(problems))
        found += library
    except NoticeError as problem:
        print(f"licence texts of {package}:\n{problem}\n(see {records})", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as failed:
        print(f"licence texts of {package}: {failed}\n{failed.stderr}", file=sys.stderr)
        return 1
    Path(out).write_text(render(package, found), encoding="utf-8")
    print(f"licence texts of {package}: {len(found)} pieces of third-party code in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
