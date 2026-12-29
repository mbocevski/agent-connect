# AgentConnect task runner. `just --list` shows every recipe.

set shell := ["bash", "-euo", "pipefail", "-c"]

# Local debug builds keep line tables only, as CI's test-build-profile does:
# backtraces keep their lines, links are faster and target directories much
# smaller. Your own CARGO_PROFILE_DEV_DEBUG wins; in CI each job decides (the
# Rust coverage job keeps Cargo's default, `true`).
export CARGO_PROFILE_DEV_DEBUG := env("CARGO_PROFILE_DEV_DEBUG", if env("CI", "") == "" { "line-tables-only" } else { "true" })

# Where the recipes write what is not the build itself (the licence report, the
# coverage reports): in the cargo target directory, which CARGO_TARGET_DIR moves out
# of the checkout, as the build is.
out := env("CARGO_TARGET_DIR", "target")

# Coverage gates (see TESTING.md)
cov_python := "85"

# A coverage run of a build that `just cov-build` made (scripts/cov.sh): it
# keeps the build and forgets the run data of the package before, where an
# ordinary run has cargo-llvm-cov clear both and build again.
cov_keep := if env("AC_COV_PREBUILT", "") == "1" { "--no-clean" } else { "" }
cov_forget := if env("AC_COV_PREBUILT", "") == "1" { "cargo llvm-cov clean --profraw-only" } else { "true" }

# The repository whose release workflow signs releases (`release-verify`):
# never taken from `gh`, whose default may be a fork.
release_repo := env("AC_RELEASE_REPO", "mbocevski/agent-connect")

default:
    @just --list

# Install toolchains, dependencies and git hooks
setup:
    rustup show active-toolchain || rustup toolchain install
    uv sync --all-packages
    prek install --install-hooks

# Format all code (Rust, Python, TOML)
fmt:
    cargo fmt --all
    uv run --all-packages ruff check --fix .
    uv run --all-packages ruff format .
    taplo format

# All static checks: every prek hook on all files + dependency policy
lint: && deny licences
    prek run --all-files

# Python only: ruff (lint + format check) and ty
lint-py:
    uv run --all-packages --frozen ruff check .
    uv run --all-packages --frozen ruff format --check .
    uv run --all-packages --frozen ty check

# Rust only: rustfmt, clippy, rustdoc, unused deps, TOML, dependency policy
lint-rust: && deny
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy -p agentconnect-core -p agentconnect-runtime --no-default-features --locked -- -D warnings
    RUSTDOCFLAGS=-Dwarnings cargo doc --workspace --no-deps --locked --quiet
    cargo shear
    uv run --no-project python scripts/check_serde_json_order.py
    taplo format --check
    taplo lint

# Dependency policy: licences, advisories, bans, sources
deny:
    cargo deny check

# Python dependency licences vs licences-py.toml (a throwaway venv, no Rust build)
licences:
    mkdir -p {{out}}/licences
    uv export --all-packages --group browser --no-emit-workspace --no-hashes --frozen --quiet --format requirements-txt --output-file {{out}}/licences/requirements.txt
    uv venv --quiet --clear {{out}}/licences/venv
    uv pip install --quiet --python {{out}}/licences/venv -r {{out}}/licences/requirements.txt
    uvx pip-licenses==5.5.5 --python {{out}}/licences/venv/bin/python --from=mixed --format=json --output-file {{out}}/licences/report.json
    uv run --no-project python scripts/check_licences.py {{out}}/licences/report.json

# Fast test tier (< 60 s): unit, property, contract
test: contract test-rust test-py

test-rust:
    scripts/ram-tmp.sh cargo nextest run --workspace --exclude agentconnect-core-py --locked

# Temporary files go to RAM where there is some (scripts/ram-tmp.sh).
# Compile what `just test` runs, without running it. The pre-push hook does this
# before it takes the suite lock (scripts/hooks/fast-tests.sh); keep it in step
# with test-rust and test-py, which run what it built.
test-build:
    cargo nextest run --workspace --exclude agentconnect-core-py --locked --no-run
    just build-relay-dev

# The harness (harness/) runs the real relay and directory binaries; build them first.
test-py: build-relay-dev
    scripts/ram-tmp.sh uv run --all-packages --frozen pytest -q -n auto --durations="${AC_PYTEST_DURATIONS:-15}"

# The tests that need a second OS user (TESTING.md), as root of a user namespace, or with sudo where there is none
test-multiuser:
    scripts/multiuser-tests.sh

# Regenerate the core test vectors in testdata/ (review the diff before committing)
vectors:
    AC_REGENERATE_VECTORS=1 cargo test -p agentconnect-core --lib --locked vectors

# Write the expected values of a runtime vector file from its Rust test, runtime/tests/<name>_vectors.rs (TESTING.md); ends as failed, so that it can't pass for a check
runtime-vectors name:
    AC_REGENERATE_VECTORS=1 cargo test -p agentconnect-runtime --locked --test {{name}}_vectors

# Contract data: every testdata/ file is in MANIFEST.json and used by its suites
contract:
    uv run --no-project python scripts/check_manifest.py

# Postgres for the directory's store comes from compose.test.yaml (loopback only);
# the demos and the malicious relay double run in demo/compose.yaml.
# Integration tier: the directory's Postgres store, the relay binary's connection limits on real time, the docker demos, the malicious relay
test-int: test-int-stores test-int-demos

# The integration tier's tests that need no demo image (CI runs the two halves as separate jobs)
test-int-stores:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo nextest run -p agentconnect-relay --locked --run-ignored only
    # A project of its own and a host port Docker picks, so two runs at once (two
    # worktrees, or this one and a leftover) don't share a container or a port.
    project="agentconnect-test-$$"
    trap 'docker compose -f compose.test.yaml -p "$project" down -v >/dev/null 2>&1' EXIT
    docker compose -f compose.test.yaml -p "$project" up -d --wait
    address="$(docker compose -f compose.test.yaml -p "$project" port postgres 5432)"
    AC_DIRECTORY_TEST_DB="postgres://directory@${address}/directory?sslmode=disable" \
        cargo nextest run -p agentconnect-directory --locked --run-ignored only

# The integration tier's docker demos and the malicious relay double
# The tests only drive docker: the test tools alone, with the daemon's clock
# from source, so the native core isn't built a second time on the host.
test-int-demos: demo-image
    AC_TESTS_WITHOUT_HARNESS=1 PYTHONPATH=daemon/src uv run --frozen --only-group dev pytest -q integration/tests

# The image every demo service runs (demo/Dockerfile); never pushed
demo-image:
    docker build -f demo/Dockerfile -t agentconnect-demo:dev {{ if env("AC_EXAMPLE_MODEL", "stub") == "real" { "--build-arg REAL_MODELS=1" } else { "" } }} .

# Demo 1 in docker compose: an A2A agent and a Claude Agent SDK agent, 1:1 (docs/demos.md)
demo: demo-image
    uv run --no-project python demo/run.py one-to-one --no-build

# Demo 2 in docker compose: an A2A, a Claude Agent SDK and a LangGraph agent in one group
demo-group: demo-image
    uv run --no-project python demo/run.py group --no-build

# Record both demos with asciinema into docs/demos/ (needs asciinema on PATH)
demo-record: demo-image
    @command -v asciinema >/dev/null || { echo "demo-record needs asciinema (https://asciinema.org)" >&2; exit 1; }
    mkdir -p docs/demos
    asciinema rec --overwrite -q -c "uv run --no-project python demo/run.py one-to-one --no-build" docs/demos/one-to-one.cast
    asciinema rec --overwrite -q -c "uv run --no-project python demo/run.py group --no-build" docs/demos/group.cast

# The nightly workflow also runs nightly-fuzz for each crate.
# Nightly tier: mutation testing, quarantined tests, long property runs
test-nightly: nightly-mutants nightly-py nightly-released-relay nightly-crashes nightly-outages nightly-relay-load

# Needs a nightly toolchain and cargo-fuzz. A crash stops it, with the input
# in <crate>/fuzz/artifacts/<target>/.
# Fuzz every target of one crate (core, relay or directory) for secs seconds each
nightly-fuzz crate secs="300":
    #!/usr/bin/env bash
    set -euo pipefail
    crate={{ quote(crate) }}
    secs={{ quote(secs) }}
    case "$crate" in
        core | relay | directory) ;;
        *) echo "nightly-fuzz: crate must be core, relay or directory" >&2; exit 2 ;;
    esac
    case "$secs" in
        '' | *[!0-9]*) echo "nightly-fuzz: secs must be a whole number" >&2; exit 2 ;;
    esac
    cd "$crate"
    targets="$(cargo +nightly fuzz list)"
    test -n "$targets" || { echo "no fuzz targets in $crate" >&2; exit 1; }
    # cargo-fuzz builds for the triple it was itself built for, and the release
    # binary that CI installs is a musl build, whose target is not installed
    # and which the address sanitizer can't link statically: name the host.
    host="$(rustc +nightly -vV | sed -n 's/^host: //p')"
    test -n "$host" || { echo "nightly-fuzz: no host triple from rustc" >&2; exit 1; }
    cargo +nightly fuzz build --target "$host"
    # The fuzzer's output and crashing inputs stay on this machine: the CI
    # log is public, and a crash is an undisclosed finding (SECURITY.md).
    out="$(mktemp -d)"
    failed=()
    for t in $targets; do
        echo "fuzzing $crate/$t for $secs s"
        mkdir "$out/$t"
        if cargo +nightly fuzz run --target "$host" "$t" -- -max_total_time="$secs" \
            -artifact_prefix="$out/$t/" >"$out/$t.log" 2>&1; then
            grep -E '^Done [0-9]+ runs' "$out/$t.log" || true
        else
            failed+=("$t")
            for f in "$out/$t"/*; do
                test -f "$f" || continue
                echo "crash in $crate/$t: input sha256 $(sha256sum <"$f" | cut -d' ' -f1)" >&2
            done
        fi
    done
    if [ "${#failed[@]}" -gt 0 ]; then
        echo "fuzz targets that failed in $crate: ${failed[*]} (output and inputs in $out)" >&2
        exit 1
    fi
    rm -rf "$out"

# Mutation testing of the core, every mutant (hours; config in .cargo/mutants.toml)
nightly-mutants *args:
    cargo mutants -p agentconnect-core --no-shuffle {{ args }}

# One shard of it, as the nightly matrix runs it: just nightly-mutants-shard 3/24
nightly-mutants-shard shard *args:
    cargo mutants -p agentconnect-core --no-shuffle --shard {{ shard }} {{ args }}

# Uncommitted edits count too; a new file only once git knows it (`git add -N`). One
# worker, at low priority and on about 8 threads: each more would build every
# dependency again, and cargo-mutants would take every core.
# Mutation testing of what this branch changes in core/, for a PR that touches it
mutants-diff *args:
    #!/usr/bin/env bash
    set -euo pipefail
    diff="$(mktemp)"
    trap 'rm -f "$diff"' EXIT
    base="$(git merge-base origin/main HEAD)"
    git diff --no-ext-diff --no-color --src-prefix=a/ --dst-prefix=b/ "$base" -- core >"$diff"
    if [ ! -s "$diff" ]; then
        echo "mutants-diff: no change in core/ since origin/main"
        exit 0
    fi
    # Kept, so that only the first run builds the dependencies.
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$(scripts/target-dir.sh "$PWD")}"
    export CARGO_TARGET_DIR
    NEXTEST_TEST_THREADS=8 nice -n 19 scripts/ram-tmp.sh cargo mutants \
        -p agentconnect-core --no-shuffle --in-diff "$diff" --jobserver-tasks 8 {{ args }}

# The relay's load tests (budgets, stalls, the purge) and the wire sizes its caps rely on (ignored by `just test`)
nightly-relay-load:
    cargo nextest run --release -p agentconnect-relay --locked --run-ignored only
    cargo nextest run --release -p agentconnect-core --locked --run-ignored only -E 'test(wire_sizes_fit_the_relay_caps)'

nightly-py: build-relay-dev
    AC_RUN_QUARANTINE=1 HYPOTHESIS_PROFILE=nightly scripts/ram-tmp.sh uv run --all-packages --frozen pytest -q -n auto --durations=15

# The harness against the released relay of integration/released-relay.image (needs docker and the image's registry)
nightly-released-relay *args: build-relay-dev
    scripts/released-relay-tests.sh {{ args }}

# Members send, commit, join and leave while nodes crash and restart, in rounds
# until the time is up; each round has a seed of its own, which it prints. A round
# that fails leaves its log and its databases (test data only) in
# target/nightly-crashes/, which the nightly uploads.
# Random runs with crashes and restarts, for `minutes`
nightly-crashes minutes="30": build-relay-dev
    #!/usr/bin/env bash
    set -euo pipefail
    seed=${AC_TEST_SEED:-$RANDOM$RANDOM}
    end=$((SECONDS + 60 * {{ minutes }}))
    keep=target/nightly-crashes
    rm -rf "$keep" && mkdir -p "$keep"
    # The databases go to RAM where there is some (see scripts/ram-tmp.sh).
    if [ -d /dev/shm ] && [ -w /dev/shm ]; then base=/dev/shm; else base=${TMPDIR:-/tmp}; fi
    work=$(mktemp -d "$base/agentconnect-crashes.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    while ((SECONDS < end)); do
        echo "nightly-crashes: round with AC_TEST_SEED=$seed"
        if ! AC_RANDOM_CRASHES=1 AC_TEST_NODE_LOG=1 AC_TEST_SEED=$seed uv run --all-packages --frozen \
            pytest -q -n auto --basetemp "$work/round" harness/tests/test_random_crashes.py \
            2>&1 | tee "$keep/round.log"; then
            tar -czf "$keep/seed-$seed-databases.tar.gz" -C "$work" round
            echo "nightly-crashes: failed with AC_TEST_SEED=$seed; kept in $keep/"
            exit 1
        fi
        seed=$((seed + 1))
    done

# Random orders of messages, joins, code comparisons and database failures, for `minutes`: each run has a seed of its own, which it prints
nightly-outages minutes="10":
    #!/usr/bin/env bash
    set -euo pipefail
    seed=${AC_TEST_SEED:-$RANDOM$RANDOM}
    # Built first: the minutes are for the runs, not for a cold build.
    cargo nextest run -p agentconnect-runtime --lib --all-features --locked --no-run
    end=$((SECONDS + 60 * {{ minutes }}))
    while ((SECONDS < end)); do
        echo "nightly-outages: AC_TEST_SEED=$seed"
        AC_TEST_SEED=$seed scripts/ram-tmp.sh cargo nextest run -p agentconnect-runtime --lib \
            --all-features --locked --status-level fail -E 'test(nothing_is_lost_in_any_order) + test(always_has_an_end)'
        seed=$((seed + 1))
    done

# Rust branch coverage (non-gating, needs a nightly toolchain)
cov-rust-branch:
    cargo +nightly llvm-cov nextest --branch -p agentconnect-core --locked --summary-only

# Coverage with gates
cov: cov-rust cov-py

# Coverage floors and the ratchet against coverage-baseline.json (the Rust components by source line, scripts/cov_ratchet.py); with AC_COV_BASE set (a pull request's run: HEAD^1 of the merge commit) also what the change adds that no test ran (scripts/cov_diff.py). Both run, and either fails the recipe.
cov-rust: _cov-rust-run
    #!/usr/bin/env bash
    set -uo pipefail
    status=0
    uv run --no-project python scripts/cov_ratchet.py check --old core={{out}}/cov/core.json --old runtime={{out}}/cov/runtime.json --old relay={{out}}/cov/relay.json --old directory={{out}}/cov/directory.json core={{out}}/cov/core.lcov runtime={{out}}/cov/runtime.lcov relay={{out}}/cov/relay.lcov directory={{out}}/cov/directory.lcov || status=$?
    if [[ -n "${AC_COV_BASE:-}" ]]; then
        uv run --no-project python scripts/cov_diff.py --base "$AC_COV_BASE" core={{out}}/cov/core.lcov runtime={{out}}/cov/runtime.lcov relay={{out}}/cov/relay.lcov directory={{out}}/cov/directory.lcov || status=$?
    fi
    exit "$status"

cov-py: _cov-py-run
    uv run --no-project python scripts/cov_ratchet.py check python={{out}}/cov/python.json

# Rewrite coverage-baseline.json from a fresh run. Commit it in the PR that raises coverage.
cov-baseline: _cov-rust-run _cov-py-run
    uv run --no-project python scripts/cov_ratchet.py update core={{out}}/cov/core.lcov runtime={{out}}/cov/runtime.lcov relay={{out}}/cov/relay.lcov directory={{out}}/cov/directory.lcov python={{out}}/cov/python.json

# Compile what `just cov` runs, and run no test: scripts/cov.sh does this before it takes the suite lock
cov-build:
    cargo llvm-cov clean --workspace
    cargo llvm-cov nextest -p agentconnect-core --locked --no-report --no-tests=pass -E 'none()'
    cargo llvm-cov nextest -p agentconnect-runtime --locked --no-report --no-tests=pass -E 'none()'
    cargo llvm-cov nextest -p agentconnect-relay --locked --no-report --no-tests=pass -E 'none()'
    cargo llvm-cov nextest -p agentconnect-directory --locked --no-report --no-tests=pass -E 'none()'
    just build-relay-dev

# Each crate's tests under coverage: llvm-cov's per-function summary (the old figure) and the lcov report the ratchet reads
_cov-rust-run:
    mkdir -p {{out}}/cov
    {{ cov_forget }}
    scripts/ram-tmp.sh cargo llvm-cov nextest -p agentconnect-core --locked {{ cov_keep }} --json --summary-only --output-path {{out}}/cov/core.json
    scripts/ram-tmp.sh cargo llvm-cov report -p agentconnect-core --lcov --output-path {{out}}/cov/core.lcov
    {{ cov_forget }}
    scripts/ram-tmp.sh cargo llvm-cov nextest -p agentconnect-runtime --locked {{ cov_keep }} --json --summary-only --output-path {{out}}/cov/runtime.json
    scripts/ram-tmp.sh cargo llvm-cov report -p agentconnect-runtime --lcov --output-path {{out}}/cov/runtime.lcov
    {{ cov_forget }}
    scripts/ram-tmp.sh cargo llvm-cov nextest -p agentconnect-relay --locked {{ cov_keep }} --ignore-filename-regex 'main\.rs$' --json --summary-only --output-path {{out}}/cov/relay.json
    scripts/ram-tmp.sh cargo llvm-cov report -p agentconnect-relay --ignore-filename-regex 'main\.rs$' --lcov --output-path {{out}}/cov/relay.lcov
    {{ cov_forget }}
    scripts/ram-tmp.sh cargo llvm-cov nextest -p agentconnect-directory --locked {{ cov_keep }} --ignore-filename-regex '(main|postgres)\.rs$' --json --summary-only --output-path {{out}}/cov/directory.json
    scripts/ram-tmp.sh cargo llvm-cov report -p agentconnect-directory --ignore-filename-regex '(main|postgres)\.rs$' --lcov --output-path {{out}}/cov/directory.lcov

# Debug relay and directory binaries for the multi-node harness (a no-op when up to date)
build-relay-dev:
    uv run --all-packages --frozen python -m agentconnect_harness.binaries

# The runtime as WebAssembly for the browser: build it as spike B did, load it
# in Node, create a group, check its size budget and run the harness's
# scenarios for a browser member (scripts/wasm.sh; needs wasm-bindgen, wasm-opt
# and Node)
wasm: build-relay-dev
    rustup target add wasm32-unknown-unknown
    scripts/wasm.sh

# The browser package sdk/web: build it, its types from the runtime's
# routes and check the files it would publish. Publishes nothing
# (scripts/web.sh; needs wasm-bindgen, wasm-opt, Node and npm)
web:
    rustup target add wasm32-unknown-unknown
    scripts/web.sh
    npm --prefix sdk/web test

# The example page with the browser package, as a folder to serve:
# just web-page wss://relay.example.org <new folder> (sdk/web/example/README.md).
web-page relay out: web
    node sdk/web/scripts/site.mjs {{ quote(relay) }} {{ quote(out) }}

# The browser member's headless-browser set (ADR-011 phase 4): runtime-wasm in
# headless Chromium against the harness relay (scripts/browser-tests.sh; needs
# the wasm32 target and wasm-bindgen; installs the `browser` dependency group
# and Playwright's Chromium). The nightly workflow runs it.
test-browser: build-relay-dev
    rustup target add wasm32-unknown-unknown
    scripts/browser-tests.sh

_cov-py-run: build-relay-dev
    mkdir -p {{out}}/cov
    scripts/ram-tmp.sh uv run --all-packages --frozen pytest -q -n auto --durations=15 --cov --cov-report=term-missing --cov-report=json:{{out}}/cov/python.json --cov-fail-under={{ cov_python }}


# A user-facing branch must add a changelog fragment (changelog.d/<slug>.<section>.md); every fragment must be well formed
changelog-check base="origin/main":
    scripts/check-changelog.sh {{ base }}

# Print the [Unreleased] section as `changelog-cut` would assemble it: CHANGELOG.md's entries, then the fragments
changelog-preview:
    @python3 scripts/changelog_fragments.py preview

# Docs must change with the user-facing code they describe (docs/MAP.toml). SKIP_DOCS=true and SKIP_README=true mirror the skip-docs and skip-readme PR labels.
docs-check base="origin/main":
    uv run --no-project python scripts/check_docs.py {{ base }}

# Regenerate the reference sections of docs/cli.md, api.md and config.md from the code
docs-gen:
    uv run --all-packages --frozen python scripts/gen_reference.py

# Everything PR CI runs (coverage runs both test suites)
ci: lint contract cov changelog-check docs-check

# Run the relay locally (AC_RELAY_ADDR, default 127.0.0.1:8080)
relay:
    cargo run -p agentconnect-relay

# Run the directory locally on the in-memory store (needs AC_DIRECTORY_HOST, AC_DIRECTORY_RELAYS and AC_DIRECTORY_TOKEN_KEYS; AC_DIRECTORY_ADDR, default 127.0.0.1:8090)
directory:
    AC_DIRECTORY_DB="${AC_DIRECTORY_DB:-memory:}" cargo run -p agentconnect-directory

# Release builds: relay and directory binaries and Python wheels
build:
    cargo build --release --locked -p agentconnect-relay -p agentconnect-directory
    uv build --all-packages --sdist --wheel --out-dir dist
    uv run --no-project python scripts/check_wheel_hooks.py dist/agentconnect_core-*.whl

# Push branch and open/refresh its PR, with labels: just pr skip-changelog
pr *labels:
    scripts/pr.sh {{ labels }}

# Rebase a PR branch onto main, re-sign every commit and push (run from its checkout)
update-branch pr:
    "{{ justfile_directory() }}/scripts/update-branch.sh" {{ pr }}

# Gated merge: refuses unless every required check is green, then puts the PR in the merge queue (a train branch: a PR of a tested batch)
merge pr train="":
    scripts/merge.sh {{ pr }} {{ train }}

# Merge PRs in order: wait for checks, queue each and wait for it to land; stops at the first failure (--batch: several PRs for one CI run)
merge-train +prs:
    scripts/merge-train.sh {{ prs }}

# Local branches and worktrees whose PR has merged: lists them; removes yours with --mine PATTERN --yes
clean-merged *args:
    scripts/clean-merged.sh {{ args }}

# Sync .github/rulesets/main.json and required checks to GitHub
apply-ruleset:
    scripts/apply-ruleset.sh

# Cut CHANGELOG [Unreleased] and the changelog.d fragments into a release section, in the release PR (version without the v; date defaults to today, UTC)
changelog-cut version date="":
    scripts/changelog-cut.sh {{ version }} {{ date }}

# Set the version everywhere and update the lock files (version without the v: a release such as 0.1.0a5 in the release PR, or a development version such as 0.1.0a6.dev0)
set-version version:
    python3 scripts/set_version.py {{ version }}
    just _lock-versions
    python3 scripts/check_version.py

# After a release: move main to the next development version (0.1.0a4 to 0.1.0a5.dev0) and update the lock files
next-dev:
    python3 scripts/set_version.py --next-dev
    just _lock-versions
    python3 scripts/check_version.py

_lock-versions:
    uv lock
    cargo update --workspace
    for p in core relay directory; do (cd "$p/fuzz" && cargo update -p "agentconnect-$p"); done

# Start a release (version without the v): make release/<version> on GitHub at the newest commit of main with a green nightly (or the one named), and release-prep/<version> here for the release PR
release-branch version commit="":
    scripts/release-branch.sh {{ version }} {{ commit }}

# Tag a release (version without the v) at the head of release/<version> and push the tag, which publishes: refuses unless that is the release commit on a commit of main, its ci run passed with macOS, and its base has a green nightly
release-tag version:
    scripts/release-tag.sh {{ version }}

# After a release (version without the v), in a new branch at origin/main: its changelog section, the fragments it shipped removed, and the next development version
release-forward version:
    scripts/release-forward.sh {{ version }}

# Verify a release's provenance and cosign signatures: every release file and both images (version without the v, e.g. 0.1.0a1)
release-verify version:
    gh release download v{{ version }} --dir dist/verify-{{ version }} --clobber
    cd dist/verify-{{ version }} && for f in *; do case "$f" in *.sigstore.json) ;; *) gh attestation verify "$f" --repo {{ release_repo }} --cert-identity https://github.com/{{ release_repo }}/.github/workflows/release.yml@refs/tags/v{{ version }} ;; esac; done
    scripts/verify-signatures.sh blobs dist/verify-{{ version }} {{ release_repo }} refs/tags/v{{ version }}
    scripts/verify-npm.sh {{ version }} {{ release_repo }}
    repo={{ release_repo }}; owner="$(tr '[:upper:]' '[:lower:]' <<<"${repo%%/*}")"; for c in relay directory; do gh attestation verify "oci://ghcr.io/$owner/agentconnect-$c:{{ version }}" --repo "$repo" --cert-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/v{{ version }}"; scripts/verify-signatures.sh image "ghcr.io/$owner/agentconnect-$c:{{ version }}" "$repo" refs/tags/v{{ version }}; done
