"""Everything that builds a release artifact is pinned and verified, and a test
keeps it that way.

The core wheel is built from the maturin in scripts/maturin-pins.txt, in the
manylinux image and with the rustup-init in scripts/wheel-build-pins.txt, each
checked by hash or digest. This test reads every file on that path
(release.yml, repro.yml, each .github/actions/**/action.yml and
build-in-container.sh), joins `\\` continuations, and fails on any line that
touches the build tools, the image, a package manager or a download and isn't
one of the known lines below. A new such line is a new thing the release
trusts: add it here only when it is pinned and checked, and say how in the
change.
"""

# ruff: noqa: E501  (the allow-list holds whole command lines)

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUILD_PATH = (
    ".github/workflows/release.yml",
    ".github/workflows/repro.yml",
    ".github/actions/core-wheel-attempt/build-in-container.sh",
)

# What a build line may touch without being listed here: nothing. These are the
# words that make a line count.
TOUCHES = re.compile(
    r"maturin|core-py|agentconnect[-_]core|rustup|rust-toolchain|manylinux|quay\.io"
    r"|uv build|python -m build|\bpip\b|pipx|uvx|\bcurl\b|\bwget\b|\|\s*(?:bash|sh)\b"
    r"|:latest|\blatest\b|\bdnf\b|\byum\b|cargo install|cargo binstall|\bnpm\b|git clone"
    r"|docker (?:pull|run)|\bdocker\b"
)


def build_path_files(root: Path = ROOT) -> dict[str, str]:
    paths = [root / p for p in BUILD_PATH]
    paths += sorted((root / ".github" / "actions").glob("**/action.yml"))
    return {str(p.relative_to(root)): p.read_text(encoding="utf-8") for p in paths}


def build_path_lines(files: Mapping[str, str]) -> list[tuple[str, str]]:
    """The (file, logical line) pairs that touch the build: `\\` continuations
    joined, whitespace collapsed, comments and the prose of `description`
    blocks left out."""
    found = []
    for path, text in files.items():
        in_block = False
        block_indent = 0
        for raw in text.replace("\\\n", " ").splitlines():
            stripped = raw.strip()
            indent = len(raw) - len(raw.lstrip())
            if in_block:
                if stripped and indent > block_indent:
                    continue
                in_block = False
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("description:"):
                in_block = stripped.endswith((">-", ">", "|", "|-"))
                block_indent = indent
                continue
            line = " ".join(stripped.split())
            if TOUCHES.search(line):
                found.append((path, line))
    return found


ALLOWED: dict[str, frozenset[str]] = {
    ".github/workflows/release.yml": frozenset(
        {
            'manylinux: "2_28"',
            'manylinux: "off"',
            "- run: rustup show active-toolchain || rustup toolchain install",
            "manylinux: ${{ matrix.manylinux }}",
            "run: uv run --no-project python scripts/check_wheel_hooks.py dist/agentconnect_core-*.whl",
            'bin="$RUNNER_TEMP/maturin-bin"',
            'scripts/install-maturin.sh "$bin"',
            '(cd core-py && "$bin/maturin" sdist --out ../dist)',
            "uv build --package agentconnect-cli --sdist --wheel --out-dir dist",
            "uv build --package agentconnect-sdk --sdist --wheel --out-dir dist",
            "RUSTUP_TOOLCHAIN=$(sed -n 's/^channel = \"\\(.*\\)\"$/\\1/p' rust-toolchain.toml)",
            'tar -xzf dist/agentconnect_core-*.tar.gz -C "$src"',
            '(cd "$src"/agentconnect_core-* && "$bin/maturin" build --release --compatibility off --out "$out")',
            'uv build --no-config --wheel --out-dir "$out" "$sdist"',
            'uv run --no-project python scripts/check_wheel_hooks.py "$out"/agentconnect_core-*.whl',
            "for platform in manylinux_2_28_x86_64 manylinux_2_28_aarch64 macosx_*_arm64 macosx_*_x86_64; do",
            'one "agentconnect_core-${VERSION}-cp312-abi3-*${platform}.whl"',
            "- run: uvx twine@7.0.0 check --strict pypi/*",
            "- uses: docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1",
            "uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0",
            "uses: docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4.8.0",
            "- uses: docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4.8.0",
            'docker buildx imagetools create --annotation "index:org.opencontainers.image.title=agentconnect-${{ matrix.component }}" --annotation "index:org.opencontainers.image.description=AgentConnect ${{ matrix.component }}" --annotation "index:org.opencontainers.image.source=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" --annotation "index:org.opencontainers.image.revision=$GITHUB_SHA" --annotation "index:org.opencontainers.image.version=$VERSION" --annotation "index:org.opencontainers.image.licenses=Apache-2.0" --tag "$IMAGE:$VERSION" "${sources[@]}"',
            "digest=$(docker buildx imagetools inspect \"$IMAGE:$VERSION\" --format '{{json .Manifest}}' | jq -r .digest)",
            'docker buildx imagetools inspect "$IMAGE@$digest"',
            'docker run --rm --pull always -v "$PWD/scripts:/smoke:ro" "${local_files[@]}" "$PYTHON_IMAGE" bash /smoke/verify-install.sh "$VERSION" "$PUBLIC_RELAY"',
        }
    ),
    ".github/workflows/repro.yml": frozenset(
        {
            '- "rust-toolchain.toml"',
            "- run: rustup show active-toolchain || rustup toolchain install",
            "run: uv run --no-project python scripts/check_wheel_hooks.py dist/agentconnect_core-*.whl",
            'bin="$RUNNER_TEMP/maturin-bin"',
            'scripts/install-maturin.sh "$bin"',
            '(cd core-py && "$bin/maturin" sdist --out ../dist)',
            "uv build --package agentconnect-cli --sdist --wheel --out-dir dist",
            "uv build --package agentconnect-sdk --sdist --wheel --out-dir dist",
            "path: dist/agentconnect_core-*.whl",
        }
    ),
    ".github/actions/core-wheel/action.yml": frozenset(
        {
            "manylinux:",
            "manylinux: ${{ inputs.manylinux }}",
        }
    ),
    ".github/actions/core-wheel-attempt/action.yml": frozenset(
        {
            "manylinux:",
            "- name: Build in the manylinux container",
            "if: inputs.manylinux != 'off'",
            "MANYLINUX: ${{ inputs.manylinux }}",
            'key="manylinux_${MANYLINUX}_$(uname -m)"',
            'image="quay.io/pypa/${key}@${digest}"',
            'docker pull "$image"',
            'docker run --rm --workdir "$GITHUB_WORKSPACE/core-py" -v "$GITHUB_WORKSPACE:$GITHUB_WORKSPACE" -e SOURCE_DATE_EPOCH -e CARGO_NET_GIT_FETCH_WITH_CLI -e CARGO_NET_RETRY -e MANYLINUX -e OUT_DIR -e "HOME=$home" --tmpfs "${home}:exec" -e "RUSTFLAGS=--remap-path-prefix=$GITHUB_WORKSPACE=/src" "$image" "$GITHUB_WORKSPACE/.github/actions/core-wheel-attempt/build-in-container.sh" ||',
            "if: inputs.manylinux == 'off'",
            "channel=$(sed -n 's/^channel = \"\\(.*\\)\"$/\\1/p' rust-toolchain.toml)",
            'rustup update --no-self-update "$channel"',
            'rustup override set "$channel"',
            'bin="$RUNNER_TEMP/maturin-bin"',
            'scripts/install-maturin.sh "$bin"',
            "cd core-py",
            '"$bin/maturin" build --release --locked --out "../$OUT_DIR"',
        }
    ),
    ".github/actions/core-wheel-attempt/build-in-container.sh": frozenset(
        {
            "until dnf install -y --disablerepo=epel perl-IPC-Cmd perl-Time-Piece; do",
            'echo "dnf install failed after $attempt attempts" >&2',
            'echo "dnf install failed (attempt $attempt); retrying" >&2',
            "dnf clean metadata || true",
            '"$root/scripts/install-rustup.sh"',
            'channel=$(sed -n \'s/^channel = "\\(.*\\)"$/\\1/p\' "$root/rust-toolchain.toml")',
            'rustup update --no-self-update "$channel"',
            'rustup override set "$channel"',
            "rustup component add llvm-tools-preview || true",
            'echo "::group::Install maturin"',
            '"$root/scripts/install-maturin.sh" /usr/local/bin',
            '/usr/local/bin/maturin build --manylinux "$MANYLINUX" --release --locked --out "../$OUT_DIR"',
        }
    ),
}


def unknown_lines(files: Mapping[str, str]) -> list[str]:
    """The lines on the build path that aren't in the allow-list."""
    return [
        f"{path}: {line}"
        for path, line in build_path_lines(files)
        if line not in ALLOWED.get(path, frozenset())
    ]


def test_the_build_path_has_only_known_lines() -> None:
    assert unknown_lines(build_path_files()) == []


def test_the_allow_list_names_no_line_that_is_gone() -> None:
    """A stale entry would let the same line back in unreviewed."""
    present = set(build_path_lines(build_path_files()))
    stale = [
        f"{p}: {line}" for p, lines in ALLOWED.items() for line in lines if (p, line) not in present
    ]
    assert stale == []


def test_every_action_on_the_build_path_is_scanned() -> None:
    scanned = set(build_path_files())
    for action in (ROOT / ".github" / "actions").glob("**/action.yml"):
        assert str(action.relative_to(ROOT)) in scanned


def _with(path: str, extra: str, *, replace: tuple[str, str] | None = None) -> dict[str, str]:
    files = dict(build_path_files())
    text = files[path]
    files[path] = text.replace(*replace) if replace else text + extra
    return files


DODGES = {
    "uv build by path": (
        ".github/workflows/release.yml",
        "\n      - run: uv build --sdist core-py\n",
        None,
    ),
    "cd and uv build": (
        ".github/workflows/release.yml",
        "\n      - run: cd core-py && uv build\n",
        None,
    ),
    "python -m build": (
        ".github/workflows/release.yml",
        "\n      - run: python -m build core-py\n",
        None,
    ),
    "pip install maturin": (
        ".github/workflows/repro.yml",
        "\n      - run: pip install maturin\n",
        None,
    ),
    "an unpinned maturin on the next line": (
        ".github/workflows/release.yml",
        "\n      - run: |\n          maturin \\\n            build core-py\n",
        None,
    ),
    "the maturin sdist, with its path changed": (
        ".github/workflows/release.yml",
        "",
        (
            '(cd core-py && "$bin/maturin" sdist --out ../dist)',
            "(cd core-py && maturin sdist --out ../dist)",
        ),
    ),
    "the pinned installer swapped for a download": (
        ".github/workflows/repro.yml",
        "",
        ('scripts/install-maturin.sh "$bin"', "curl -sSf https://example.org/maturin | sh"),
    ),
    "the build script installs rust unchecked": (
        ".github/actions/core-wheel-attempt/build-in-container.sh",
        "\ncurl --proto '=https' -sSf https://sh.rustup.rs | sh -s -- -y\n",
        None,
    ),
    "the build script gets another tool": (
        ".github/actions/core-wheel-attempt/build-in-container.sh",
        "\npip install patchelf\n",
        None,
    ),
    "an action step runs cargo install": (
        ".github/actions/core-wheel-attempt/action.yml",
        "\n    - run: cargo install cargo-auditable\n",
        None,
    ),
    "the manylinux image back on a moving tag": (
        ".github/actions/core-wheel-attempt/action.yml",
        "",
        ('image="quay.io/pypa/${key}@${digest}"', 'image="quay.io/pypa/${key}:latest"'),
    ),
    "a new action that builds a wheel": (
        ".github/actions/core-wheel/action.yml",
        "\n    - run: uv build core-py\n",
        None,
    ),
    "the build script's rustup call changed": (
        ".github/actions/core-wheel-attempt/build-in-container.sh",
        "",
        (
            '"$root/scripts/install-rustup.sh"',
            '"$root/scripts/install-rustup.sh" && rustup self update',
        ),
    ),
}


@pytest.mark.parametrize("name", sorted(DODGES))
def test_each_dodge_fails_the_guard(name: str) -> None:
    path, extra, replace = DODGES[name]
    files = _with(path, extra, replace=replace)
    if replace:
        assert replace[0] in build_path_files()[path], (
            "the line this dodge edits is gone: update it"
        )
    assert unknown_lines(files), name


def test_a_continued_line_is_read_whole() -> None:
    lines = build_path_lines({"x.yml": "      - run: |\n          maturin \\\n            build\n"})
    assert lines == [("x.yml", "maturin build")]
