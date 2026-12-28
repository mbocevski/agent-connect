"""What is published carries its licences (scripts/check_licence_files.py)."""

import importlib.util
import io
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path
from types import ModuleType

import pytest


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_licence_files", Path(__file__).resolve().parents[1] / "check_licence_files.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_licence_files"] = module
    spec.loader.exec_module(module)
    return module


check = _load()
ROOT = Path(__file__).resolve().parents[2]
OWN = {name: (ROOT / name).read_text(encoding="utf-8") for name in ("LICENSE", "NOTICE")}
TEXTS = "Third-party code\n\nopenmls 1.0.0\n    MIT\nRust's standard library\n    MIT\n"
CORE = {**OWN, "third-party-licences/THIRD-PARTY-LICENCES.txt": TEXTS}
IMAGE = {
    **{f"agentconnect/{name}": text for name, text in OWN.items()},
    "agentconnect/THIRD-PARTY-LICENCES.txt": TEXTS,
    "agentconnect/libgcc_s/copyright": "GCC",
    "agentconnect/libgcc_s/source": "https://example.org",
    "libc6/copyright": "glibc",
}


def _wheel(tmp: Path, name: str, files: dict[str, str]) -> Path:
    path = tmp / f"{name}-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as wheel:
        wheel.writestr("LICENSE", "a file of the package, not of its metadata")
        for file, text in files.items():
            wheel.writestr(f"{name}-1.0.dist-info/licenses/{file}", text)
    return path


def _sdist(tmp: Path, files: dict[str, str]) -> Path:
    path = tmp / "agentconnect_cli-1.0.tar.gz"
    with tarfile.open(path, "w:gz") as sdist:
        for file, text in files.items():
            info = tarfile.TarInfo(f"agentconnect_cli-1.0/{file}")
            info.size = len(text.encode())
            sdist.addfile(info, io.BytesIO(text.encode()))
    return path


def _image(tmp: Path, files: dict[str, str]) -> Path:
    for file, text in files.items():
        (tmp / "doc" / file).parent.mkdir(parents=True, exist_ok=True)
        (tmp / "doc" / file).write_text(text, encoding="utf-8")
    return tmp / "doc"


def _without(files: dict[str, str], name: str) -> dict[str, str]:
    return {file: text for file, text in files.items() if file != name}


def test_what_has_its_licences_passes(tmp_path: Path) -> None:
    whole = [
        _wheel(tmp_path, "agentconnect_core", CORE),
        _wheel(tmp_path, "agentconnect_cli", OWN),
        _sdist(tmp_path, OWN),
        _image(tmp_path, IMAGE),
    ]
    assert check.main(["check", *map(str, whole)]) == 0


@pytest.mark.parametrize("name", CORE)
def test_a_core_wheel_without_one_is_refused(tmp_path: Path, name: str) -> None:
    [problem] = check.missing(_wheel(tmp_path, "agentconnect_core", _without(CORE, name)))
    assert problem.startswith(f"{name} is missing")


@pytest.mark.parametrize("name", OWN)
def test_an_sdist_without_one_is_refused(tmp_path: Path, name: str) -> None:
    files = {**_without(OWN, name), f"src/{name}": OWN[name]}
    [problem] = check.missing(_sdist(tmp_path, files))
    assert problem.startswith(f"{name} is missing")


@pytest.mark.parametrize("name", IMAGE)
def test_an_image_without_one_is_refused(tmp_path: Path, name: str) -> None:
    [problem] = check.missing(_image(tmp_path, _without(IMAGE, name)))
    assert problem.startswith(f"{name.removeprefix('agentconnect/')} is missing")


def test_a_text_that_names_no_code_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty = CORE | {"third-party-licences/THIRD-PARTY-LICENCES.txt": "Third-party code\n"}
    path = _wheel(tmp_path, "agentconnect_core", empty)
    assert check.main(["check", str(path)]) == 1
    assert f"{path}: third-party-licences/THIRD-PARTY-LICENCES.txt is missing or" in (
        capsys.readouterr().err
    )


@pytest.mark.parametrize("name", [*OWN, "THIRD-PARTY-LICENCES.txt"])
def test_the_text_beside_the_binaries_has_all_of_theirs(tmp_path: Path, name: str) -> None:
    parts = {**OWN, "THIRD-PARTY-LICENCES.txt": TEXTS}
    path = tmp_path / "agentconnect-licences-x86_64-linux.txt"
    path.write_text("\n".join(parts.values()), encoding="utf-8")
    assert check.missing(path) == []
    path.write_text("\n".join(_without(parts, name).values()), encoding="utf-8")
    [problem] = check.missing(path)
    assert problem.startswith(f"{name} is missing")


def test_what_it_does_not_know_is_refused(tmp_path: Path) -> None:
    assert check.missing(tmp_path / "agentconnect-relay") == [
        "it is no wheel, sdist, folder or text"
    ]


@pytest.mark.parametrize("package", ["core-py", "daemon", "sdk/python"])
def test_a_python_package_has_the_projects_licence(package: str) -> None:
    """A build takes no file from above its folder, so each has a copy."""
    folder = ROOT / package
    project = tomllib.loads((folder / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    for name, text in OWN.items():
        assert name in project["license-files"]
        assert (folder / name).read_text(encoding="utf-8") == text


def test_the_images_are_checked_where_they_are_tested() -> None:
    smoke = (ROOT / "scripts" / "smoke-image.sh").read_text(encoding="utf-8")
    assert "check_licence_files.py" in smoke


def test_a_release_looks_into_everything_it_built() -> None:
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "dist/*.whl dist/*.tar.gz dist/agentconnect-licences-*.txt\n" in release
    assert '"dist/agentconnect-licences-$TARGET.txt"' in release
