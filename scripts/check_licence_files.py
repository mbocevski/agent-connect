#!/usr/bin/env python3
"""Check that what is published carries its licences.

usage: check_licence_files.py <wheel | sdist | image's /usr/share/doc | text>...

A wheel, an sdist and an image have the project's LICENSE and NOTICE. The core
wheel and the images also have the texts of the code compiled into them
(scripts/third_party_notices.py writes them), and an image those of the files
it takes from Debian. The text is the file beside a release's binaries, with all
of theirs in one.
"""

from __future__ import annotations

import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OWN = ("LICENSE", "NOTICE")
THIRD_PARTY = "THIRD-PARTY-LICENCES.txt"
# What the texts of any of our binaries name: a crate and the standard library.
NAMED = ("\nopenmls ", "\nRust's standard library\n")
IMAGE = ("agentconnect/libgcc_s/copyright", "agentconnect/libgcc_s/source", "libc6/copyright")


def wheel_files(path: Path) -> dict[str, str]:
    """The files of a wheel's licence folder."""
    with zipfile.ZipFile(path) as wheel:
        return {
            name.partition(".dist-info/licenses/")[2]: wheel.read(name).decode("utf-8", "replace")
            for name in wheel.namelist()
            if ".dist-info/licenses/" in name
        }


def sdist_files(path: Path) -> dict[str, str]:
    """The project's licence files at the top of an sdist."""
    found: dict[str, str] = {}
    with tarfile.open(path) as sdist:
        for member in sdist:
            name = member.name.partition("/")[2]
            if name in OWN and (file := sdist.extractfile(member)):
                found[name] = file.read().decode("utf-8", "replace")
    return found


def image_files(path: Path) -> dict[str, str]:
    """The files of an image's /usr/share/doc that count here."""
    wanted = [f"agentconnect/{name}" for name in (*OWN, THIRD_PARTY)]
    return {
        name.removeprefix("agentconnect/"): (path / name).read_text(encoding="utf-8")
        for name in (*wanted, *IMAGE)
        if (path / name).is_file()
    }


def missing(path: Path) -> list[str]:
    """What is missing from an artifact."""
    own = {name: (ROOT / name).read_text(encoding="utf-8") for name in OWN}
    third_party = ""
    more: tuple[str, ...] = ()
    if path.is_dir():
        files = image_files(path)
        third_party = THIRD_PARTY
        more = tuple(name.removeprefix("agentconnect/") for name in IMAGE)
    elif path.suffix == ".whl":
        files = wheel_files(path)
        if path.name.startswith("agentconnect_core-"):
            third_party = f"third-party-licences/{THIRD_PARTY}"
    elif path.name.endswith(".tar.gz"):
        files = sdist_files(path)
    elif path.suffix == ".txt":
        whole = path.read_text(encoding="utf-8")
        files = {name: text for name, text in own.items() if text in whole}
        files[third_party := THIRD_PARTY] = whole
    else:
        return ["it is no wheel, sdist, folder or text"]
    problems = [
        f"{name} is missing or isn't the project's"
        for name, text in own.items()
        if files.get(name) != text
    ]
    problems += [f"{name} is missing or empty" for name in more if not files.get(name, "").strip()]
    if third_party and not all(one in files.get(third_party, "") for one in NAMED):
        problems.append(f"{third_party} is missing or doesn't name the code compiled in")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) < 2:  # noqa: PLR2004
        print(__doc__, file=sys.stderr)
        return 2
    failed = False
    for one in argv[1:]:
        problems = missing(Path(one))
        failed |= bool(problems)
        for problem in problems:
            print(f"{one}: {problem}", file=sys.stderr)
        if not problems:
            print(f"{one}: has its licences")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
