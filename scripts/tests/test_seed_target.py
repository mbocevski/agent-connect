"""scripts/seed-target.sh, against real (tiny) cargo workspaces.

A new build folder of the pre-push hook starts from a copy of the dependencies'
builds. What must never happen: something of the workspace comes with them and
is run, or used in place of a changed file. Whatever isn't right means a normal
build.

Two checkouts of one workspace with a dependency outside it. `cp` is wrapped, so
that the copies are made on file systems without reflinks too.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "seed-target.sh"
HOOK = REPO / "scripts" / "hooks" / "fast-tests.sh"

pytestmark = [
    pytest.mark.skipif(
        sys.platform != "linux"
        or not all(shutil.which(t) for t in ("git", "cargo", "jq", "bash", "flock", "sha256sum")),
        reason="needs Linux with git, cargo, jq, bash and flock",
    ),
    # Real cargo builds of tiny crates, more than the default 10 s on a loaded
    # CI runner.
    pytest.mark.timeout(180),
]

# 2020-01-01: older than anything a test builds.
OLD = 1_577_836_800

# Whether the lock was held, and how, when something was copied or moved.
CP = """#!/bin/sh
[ -z "$CP_FAILS" ] || { echo "cp: failed to clone: Operation not supported" >&2; exit 1; }
n=$#
while [ "$n" -gt 0 ]; do
    a=$1
    shift
    case "$a" in
    --reflink=always) set -- "$@" --reflink=auto ;;
    */.seed-[0-9a-f]*)
        if flock -n -x "${a%/*}/.seed.lock" true; then held=free
        elif flock -n -s "${a%/*}/.seed.lock" true; then held=shared
        else held=exclusive; fi
        echo "copy $held" >>"$LOCK_LOG"
        set -- "$@" "$a" ;;
    *) set -- "$@" "$a" ;;
    esac
    n=$((n - 1))
done
exec REAL "$@"
"""

MV = """#!/bin/sh
for last; do :; done
case "$last" in
*/.seed-[0-9a-f]*)
    if flock -n -s "${last%/*}/.seed.lock" true; then echo "swap unlocked-or-shared" >>"$LOCK_LOG"
    else echo "swap exclusive" >>"$LOCK_LOG"; fi ;;
esac
exec REAL "$@"
"""


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _old(checkout: Path) -> None:
    for path in checkout.rglob("*"):
        if path.is_file():
            os.utime(path, (OLD, OLD))


@dataclass
class Scene:
    tmp: Path

    @property
    def root(self) -> Path:
        return self.tmp / f"ac-target-{os.getuid()}"

    def env(self, **extra: str) -> dict[str, str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("GIT_", "CARGO_TARGET", "AC_"))
            and k not in ("CI", "RUSTFLAGS", "RUSTC_WRAPPER")
        }
        env |= {
            "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "AC_TARGET_PARENT": str(self.tmp),
            "CARGO_TERM_COLOR": "never",
            "LOCK_LOG": str(self.tmp / "locks.log"),
        }
        env |= extra
        return env

    def checkout(self, name: str) -> Path:
        """A workspace with a library, its test, a binary and a build script,
        all older than any build."""
        work = self.tmp / name
        _write(
            work / "Cargo.toml",
            '[package]\nname = "probe"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\ndep = { path = "../dep" }\n\n[workspace]\n',
        )
        _write(work / "Cargo.lock", _LOCK)
        _write(
            work / "src" / "lib.rs",
            'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\npub fn f() -> u8 {\n    dep::f()\n}\n',
        )
        _write(work / "src" / "main.rs", "fn main() {\n    let _ = probe::G;\n}\n")
        _write(
            work / "build.rs",
            "fn main() {\n"
            '    println!("cargo:rerun-if-changed=in.txt");\n'
            '    let out = std::env::var("OUT_DIR").unwrap();\n'
            '    let text = std::fs::read_to_string("in.txt").unwrap();\n'
            '    let code = format!("pub const G: &str = {:?};", text.trim());\n'
            '    std::fs::write(out + "/gen.rs", code).unwrap();\n'
            "}\n",
        )
        _write(work / "in.txt", "first\n")
        _write(
            work / "tests" / "gen.rs",
            '#[test]\nfn generated() {\n    assert_eq!(probe::G, "first");\n}\n',
        )
        _old(work)
        return work

    def target(self, checkout: Path) -> Path:
        return self.root / f"{checkout.name}-build"

    def cargo(self, checkout: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["cargo", *args, "--offline", "--locked"],
            cwd=checkout,
            env=self.env(CARGO_TARGET_DIR=str(self.target(checkout))),
            capture_output=True,
            text=True,
            check=False,
        )

    def seed(self, cmd: str, checkout: Path, **env: str) -> subprocess.CompletedProcess[str]:
        done = subprocess.run(
            ["bash", str(SCRIPT), cmd, str(checkout), str(self.target(checkout))],
            env=self.env(**env),
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, done.stdout + done.stderr
        return done

    def seeds(self) -> list[Path]:
        return sorted(self.root.glob(".seed-[0-9a-f]*"))

    def published(self, name: str = "first") -> Path:
        work = self.checkout(name)
        self.root.mkdir(mode=0o700, exist_ok=True)
        built = self.cargo(work, "test", "--all-targets")
        assert built.returncode == 0, built.stderr
        out = self.seed("publish", work).stdout
        assert "kept the dependencies' builds" in out, out
        return work


_LOCK = """version = 4

[[package]]
name = "dep"
version = "0.1.0"

[[package]]
name = "probe"
version = "0.1.0"
dependencies = [
 "dep",
]
"""


@pytest.fixture
def scene(tmp_path: Path) -> Scene:
    for name, text in (("cp", CP), ("mv", MV)):
        real = shutil.which(name)
        assert real is not None
        shim = tmp_path / "bin" / name
        _write(shim, text.replace("REAL", real))
        shim.chmod(0o755)
    _write(
        tmp_path / "dep" / "Cargo.toml",
        '[package]\nname = "dep"\nversion = "0.1.0"\nedition = "2021"\n',
    )
    _write(tmp_path / "dep" / "src" / "lib.rs", "pub fn f() -> u8 {\n    1\n}\n")
    _old(tmp_path / "dep")
    return Scene(tmp_path)


def _executables(folder: Path) -> list[str]:
    return sorted(
        p.name
        for p in folder.rglob("*")
        if p.is_file() and os.access(p, os.X_OK) and not p.name.startswith("build")
    )


def test_a_new_checkout_builds_only_the_workspace_from_the_seed(scene: Scene) -> None:
    scene.published()
    second = scene.checkout("second")
    assert "copied from" in scene.seed("use", second).stdout
    built = scene.cargo(second, "test", "--all-targets", "--verbose")
    assert built.returncode == 0, built.stderr
    assert "Fresh dep" in built.stderr
    assert "Compiling probe" in built.stderr


def test_a_changed_file_is_compiled_although_it_is_older_than_the_seed(scene: Scene) -> None:
    scene.published()
    second = scene.checkout("second")
    with (second / "src" / "lib.rs").open("a", encoding="utf-8") as lib:
        lib.write('compile_error!("changed after the seed was built");\n')
    _old(second)
    scene.seed("use", second)
    built = scene.cargo(second, "test", "--all-targets")
    assert built.returncode != 0
    assert "changed after the seed was built" in built.stderr


def test_a_build_script_runs_again_although_its_input_is_older_than_the_seed(
    scene: Scene,
) -> None:
    scene.published()
    assert not list(scene.seeds()[0].rglob("gen.rs"))
    assert not [p for p in scene.seeds()[0].rglob("*") if "probe" in p.name]
    second = scene.checkout("second")
    _write(second / "in.txt", "second\n")
    _old(second)
    scene.seed("use", second)
    built = scene.cargo(second, "test", "--all-targets")
    # The test expects "first": it sees the new input.
    assert built.returncode != 0
    assert "second" in built.stdout + built.stderr
    outputs = [p.read_text(encoding="utf-8") for p in scene.target(second).rglob("gen.rs")]
    assert outputs == ['pub const G: &str = "second";']


def test_no_binary_of_an_earlier_branch_is_in_the_seed(scene: Scene) -> None:
    """The source folder built a binary and a test that its checkout no longer
    has, so `cargo clean` doesn't know them as the workspace's."""
    work = scene.checkout("first")
    scene.root.mkdir(mode=0o700)
    gone = scene.target(work) / "debug"
    assert scene.cargo(work, "test", "--all-targets").returncode == 0
    for rel in (
        "leftover",
        "deps/leftover-0123456789abcdef",
        "build/leftover/0123456789abcdef/out/leftover-0123456789abcdef",
        "examples/leftover",
    ):
        _write(gone / rel, "#!/bin/sh\n")
        (gone / rel).chmod(0o755)
    scene.seed("publish", work)
    assert _executables(scene.seeds()[0]) == []


def test_the_harness_folder_takes_the_new_checkouts_name(scene: Scene) -> None:
    def harness(checkout: Path) -> Path:
        out = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; from pathlib import Path; "
                "from agentconnect_harness.binaries import target_dir; "
                "print(target_dir(Path(sys.argv[1]), {'CARGO_TARGET_DIR': sys.argv[2]}))",
                str(checkout),
                str(scene.target(checkout)),
            ],
            env={**os.environ, "PYTHONPATH": str(REPO / "harness" / "src")},
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        return Path(out)

    work = scene.checkout("first")
    scene.root.mkdir(mode=0o700)
    assert scene.cargo(work, "test", "--all-targets").returncode == 0
    built = subprocess.run(
        ["cargo", "build", "--offline", "--locked"],
        cwd=work,
        env=scene.env(CARGO_TARGET_DIR=str(harness(work))),
        capture_output=True,
        check=False,
    )
    assert built.returncode == 0
    scene.seed("publish", work)
    second = scene.checkout("second")
    scene.seed("use", second)
    assert list(harness(second).rglob("libdep*.rlib"))
    assert [p.name for p in (scene.target(second) / "harness").iterdir()] == [harness(second).name]
    assert _executables(scene.target(second)) == []


def test_the_seed_is_copied_under_a_shared_lock_and_swapped_under_an_exclusive_one(
    scene: Scene,
) -> None:
    work = scene.published()
    log = scene.tmp / "locks.log"
    assert log.read_text(encoding="utf-8").splitlines() == ["swap exclusive"]
    log.unlink()
    scene.seed("use", scene.checkout("second"))
    assert log.read_text(encoding="utf-8").splitlines() == ["copy shared"]
    # A newer seed of another Cargo.lock takes the older one's place.
    with (work / "Cargo.lock").open("a", encoding="utf-8") as lock:
        lock.write("# another\n")
    before = scene.seeds()
    scene.seed("publish", work)
    assert len(scene.seeds()) == 1
    assert scene.seeds() != before


def test_every_checkout_computes_the_same_name_with_a_tool_missing(scene: Scene) -> None:
    """Each checkout runs its own copy of the script, at its own path, and the
    shell's "command not found" would name it."""
    work = scene.published()
    used: list[list[str]] = []
    for checkout in ("one", "two"):
        scripts = scene.tmp / checkout / "scripts"
        scripts.mkdir(parents=True)
        for script in ("seed-target.sh", "target-dir.sh", "clean-workspace-artifacts.sh"):
            shutil.copy2(REPO / "scripts" / script, scripts / script)
        shutil.rmtree(scene.seeds()[0])
        subprocess.run(
            [
                "bash",
                str(scripts / "seed-target.sh"),
                "publish",
                str(work),
                str(scene.target(work)),
            ],
            env=scene.env(CXX="no-such-compiler"),
            capture_output=True,
            check=True,
        )
        used.append([seed.name for seed in scene.seeds()])
    assert len(used[0]) == 1
    assert used[0] == used[1]


def test_the_seed_still_builds_after_the_folder_it_came_from_is_gone(scene: Scene) -> None:
    """`just clean-merged` removes a worktree's build folder. A dependency's
    build script leaves paths into it behind: a generated file, and a library
    in OUT_DIR that the workspace's tests link."""
    dep = scene.tmp / "dep"
    _write(dep / "c.c", "int answer(void) { return 42; }\n")
    _write(
        dep / "build.rs",
        "use std::process::Command;\n"
        "fn main() {\n"
        '    let out = std::env::var("OUT_DIR").unwrap();\n'
        "    let run = |c: &mut Command| assert!(c.status().unwrap().success());\n"
        '    run(Command::new("cc").args(["-c", "c.c", "-o"]).arg(format!("{out}/c.o")));\n'
        '    let lib = format!("{out}/libanswer.a");\n'
        '    run(Command::new("ar").arg("crs").arg(lib).arg(format!("{out}/c.o")));\n'
        '    std::fs::write(format!("{out}/one.rs"), "pub const ONE: u8 = 1;").unwrap();\n'
        '    println!("cargo:rustc-link-search=native={out}");\n'
        '    println!("cargo:rustc-link-lib=static=answer");\n'
        "}\n",
    )
    _write(
        dep / "src" / "lib.rs",
        'include!(concat!(env!("OUT_DIR"), "/one.rs"));\n'
        'extern "C" {\n    fn answer() -> i32;\n}\n'
        "pub fn f() -> u8 {\n    assert_eq!(unsafe { answer() }, 42);\n    ONE\n}\n",
    )
    _old(dep)
    work = scene.published()
    second = scene.checkout("second")
    scene.seed("use", second)
    shutil.rmtree(scene.target(work))
    shutil.rmtree(work)
    built = scene.cargo(second, "test", "--all-targets", "--verbose")
    assert built.returncode == 0, built.stdout + built.stderr
    assert "Fresh dep" in built.stderr


def test_what_a_killed_run_left_is_removed_once_it_is_old(scene: Scene) -> None:
    work = scene.published()
    kept = [scene.root / "other.seed-2-123456", scene.root / "other"]
    gone = [
        scene.root / ".seed-tmp.1",
        scene.root / "other.seed-4242",
        scene.target(work).with_name(f"{scene.target(work).name}.seed-4242"),
    ]
    for folder in kept + gone:
        folder.mkdir(exist_ok=True)
    scene.seed("publish", work)
    assert all(folder.exists() for folder in kept + gone)
    # An hour on: `find` is told that everything is that old.
    real = shutil.which("find")
    assert real is not None
    shim = scene.tmp / "bin" / "find"
    _write(
        shim,
        "#!/bin/bash\n"
        'args=(); for a; do [[ "$a" != +60 ]] || a=-60; args+=("$a"); done\n'
        f'exec {real} "${{args[@]}}"\n',
    )
    shim.chmod(0o755)
    scene.seed("publish", work)
    assert not any(folder.exists() for folder in gone)
    assert all(folder.exists() for folder in kept)
    assert len(scene.seeds()) == 1


def test_a_folder_a_cargo_builds_into_is_not_published(scene: Scene) -> None:
    work = scene.checkout("first")
    scene.root.mkdir(mode=0o700)
    assert scene.cargo(work, "test", "--all-targets").returncode == 0
    with (scene.target(work) / "debug" / ".cargo-lock").open("a") as held:
        import fcntl  # noqa: PLC0415 - not on Windows, where these are skipped

        fcntl.flock(held, fcntl.LOCK_EX)
        scene.seed("publish", work)
    assert scene.seeds() == []
    assert list(scene.root.glob(".seed-tmp.*")) == []


def _lock_changed(scene: Scene, checkout: Path) -> None:
    with (checkout / "Cargo.lock").open("a", encoding="utf-8") as lock:
        lock.write("# another\n")


def _old_seed(scene: Scene, checkout: Path) -> None:
    os.utime(scene.seeds()[0] / ".ac-seed", (OLD, OLD))


def _writable_by_others(scene: Scene, checkout: Path) -> None:
    scene.seeds()[0].chmod(0o775)


def _a_link(scene: Scene, checkout: Path) -> None:
    seed = scene.seeds()[0]
    moved = scene.tmp / "elsewhere"
    seed.rename(moved)
    seed.symlink_to(moved)


def _another_compiler(scene: Scene, checkout: Path) -> None:
    cc = scene.tmp / "bin" / "cc"
    _write(
        cc,
        f'#!/bin/sh\n[ "$1" = --version ] && echo other && exit\nexec {shutil.which("cc")} "$@"\n',
    )
    cc.chmod(0o755)


@pytest.mark.parametrize(
    ("break_it", "env", "said"),
    [
        (_lock_changed, {}, "no seed for this toolchain"),
        (_another_compiler, {}, "no seed for this toolchain"),
        (_old_seed, {}, "older than 7 days"),
        (_writable_by_others, {}, "not a directory of yours"),
        (_a_link, {}, "not a directory of yours"),
        (None, {"CP_FAILS": "1"}, "couldn't be copied"),
        (None, {"AC_NO_SEED": "1"}, "AC_NO_SEED is set"),
    ],
)
def test_whatever_is_wrong_is_one_line_and_a_normal_build(
    scene: Scene, break_it: object, env: dict[str, str], said: str
) -> None:
    scene.published()
    second = scene.checkout("second")
    if callable(break_it):
        break_it(scene, second)
    out = scene.seed("use", second, **env).stdout.splitlines()
    assert len(out) == 1
    assert said in out[0]
    assert out[0].endswith("building from scratch")
    assert not scene.target(second).exists()
    assert list(scene.root.glob("*-build.seed-*")) == []


@pytest.mark.parametrize("env", [{"CI": "true"}, {"AC_TARGET_CLEANED": "x:y"}])
def test_ci_and_the_merge_train_neither_take_nor_leave_a_seed(
    scene: Scene, env: dict[str, str]
) -> None:
    work = scene.published()
    second = scene.checkout("second")
    assert scene.seed("use", second, **env).stdout == ""
    assert not scene.target(second).exists()
    shutil.rmtree(scene.seeds()[0])
    assert scene.seed("publish", work, **env).stdout == ""
    assert scene.seeds() == []


def test_a_folder_that_holds_something_is_left_alone(scene: Scene) -> None:
    scene.published()
    second = scene.checkout("second")
    _write(scene.target(second) / "kept", "mine\n")
    assert scene.seed("use", second).stdout == ""
    assert [p.name for p in scene.target(second).iterdir()] == ["kept"]


def test_only_the_pre_push_hook_calls_it() -> None:
    """The merge train, coverage, CI and releases build from scratch: nothing
    else names the script."""
    files = [REPO / "justfile", *(REPO / ".github").rglob("*.y*ml")]
    files += [p for p in (REPO / "scripts").rglob("*.sh") if p != SCRIPT]
    named = [p for p in files if "seed-target" in p.read_text(encoding="utf-8")]
    assert named == [HOOK]


@pytest.mark.parametrize(("status", "calls"), [("0", ["use", "publish"]), ("1", ["use"])])
def test_the_hook_publishes_only_after_its_tests_passed(
    tmp_path: Path, status: str, calls: list[str]
) -> None:
    repo = tmp_path / "repo"
    for script in ("hooks/fast-tests.sh", "target-dir.sh", "suite-lock.sh"):
        (repo / "scripts" / script).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / "scripts" / script, repo / "scripts" / script)
    _write(repo / "scripts" / "seed-target.sh", '#!/bin/sh\necho "$1" >>"$SEED_LOG"\n')
    (repo / "scripts" / "seed-target.sh").chmod(0o755)
    just = tmp_path / "bin" / "just"
    _write(just, '#!/bin/sh\n[ "$1" = test-build ] && exit 0\nexit "$JUST_STATUS"\n')
    just.chmod(0o755)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("GIT_", "PRE_COMMIT_", "CARGO_TARGET", "AC_"))
    }
    env |= {
        "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "AC_TARGET_PARENT": str(tmp_path),
        "AC_SUITE_LOCK": str(tmp_path / "suite.lock"),
        "SEED_LOG": str(tmp_path / "seed.log"),
        "JUST_STATUS": status,
    }
    subprocess.run(["git", "init", "-q", str(repo)], env=env, check=True)
    done = subprocess.run(
        ["bash", str(repo / "scripts" / "hooks" / "fast-tests.sh")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == int(status), done.stdout + done.stderr
    assert (tmp_path / "seed.log").read_text(encoding="utf-8").split() == calls
