# Testing

How we test AgentConnect. The goal: tests that are fast, deterministic and
hard to skip. The protocol is in `SPEC.md`; commands live in the `justfile`.

## Tiers

| Command | Contents | Budget | Network / docker | Runs |
|---|---|---|---|---|
| `just test` | Rust and Python unit, property and contract tests (`just contract`), multi-node harness scenarios | < 60 s | loopback only | pre-push, CI |
| `just test-int` | docker compose integration: Postgres for the directory store (`compose.test.yaml`), and the demos and the malicious relay double (`demo/compose.yaml`, `integration/tests`); the relay binary's connection limits on real time and its memory under stalled connections (`relay/tests/limits_int.rs`) and the directory binary's shutdown on SIGTERM and SIGINT (`directory/tests/shutdown_int.rs`), both `#[ignore]`d in the fast tier | < 10 min once the image is built | docker | CI (`integration` jobs `stores` and `demos`, `just test-int-stores` and `just test-int-demos`; not part of `ci-ok`) |
| `just test-browser` | the browser member's headless-browser set (`harness/browser/tests`): runtime-wasm built for the web, in headless Chromium, Firefox and WebKit, against the harness relay: the relay link, the browser keystore on real IndexedDB, and the browser storage on real OPFS in a dedicated worker, also with its file calls made to fail and with the worker ended at each point of the core's receive and of a running member's, between any two file calls of one, and around the write and the deletion of an invite's or a join's secret; and a member whose module panics, whose files fail for good while it sends, or whose databases have damaged pages, opened again in a new worker by the script the page uses. `test_example.py` walks through the example page of the browser package as an application would have it: `scripts/packaged-page.sh` packs `sdk/web`, installs the packed file and bundles `sdk/web/example` with Rspack, without a rule for the package. It walks through the folder that `just web-page` makes to be served to others too. It needs wasm-opt, Node and npm (it fetches the bundler), and the `browser` dependency group (Playwright, kept out of `dev`, so `just test` and PR CI never install it) and downloads Playwright's browsers into its cache (`AC_BROWSERS` narrows the engines; the workflow runs one job for each, side by side, and passes only if all do) | minutes | loopback, npm's registry for the bundler, and Playwright's CDN for the browser | `browser-tests` workflow: nightly, on a pull request that changes the set itself (`harness/browser/`, its scripts or the workflow), `runtime-wasm/` or `sdk/web/`, and on demand; non-gating. A change in `runtime/` or `core/` doesn't start it on the pull request: `just merge-train --batch` starts it on the train branch and merges only when it passed (CONTRIBUTING.md has the paths). For a pull request that no batch takes and that can affect a browser member, start it by hand (`gh workflow run browser-tests.yml --ref <branch>`) and wait for its result before the merge |
| `just test-nightly` | mutation testing, long property runs (`HYPOTHESIS_PROFILE=nightly`), quarantined tests, the harness against a released relay ([below](#against-a-released-relay)), random runs in which members work while nodes crash and restart (`just nightly-crashes`, rounds until 30 minutes are up; a failure names its `AC_TEST_SEED`), random orders of messages, joins, code comparisons and database failures (`just nightly-outages`, new seeds until 10 minutes are up; `AC_TEST_SEED` sets the first, so the last one a failed run printed repeats it), the relay's load tests and the wire sizes its caps rely on (`just nightly-relay-load`: sender budget, stall resistance, the purge, the largest Welcome and commits), every fuzz target (`just nightly-fuzz <crate>`); criterion benchmarks as they land | hours | as needed | nightly workflow, non-gating |
| `just ci` | exactly the PR pipeline: `lint`, `contract`, `cov` (both test suites, gates and ratchet), `changelog-check`, `docs-check` | minutes | none | PR CI (`ci-ok`) |

`just test` must stay under 60 seconds on a laptop. If it gets slower, move
the slow test to a higher tier or make it faster. Do not raise the budget.
The Python suite runs on every core (`pytest -n auto`, pytest-xdist); each
worker starts its own relay, and every worker uses the controller's seed.

Of the tests that `just test-browser` runs, `test_example_clicks.py` has no member
and no relay. It changes what the example page shows between the press and the release
of a click, by mouse, finger and key, with a stand-in for the browser package.

Mutation testing (`just nightly-mutants`) runs cargo-mutants on `core` with
the settings in `.cargo/mutants.toml`: nextest, with its `mutants` profile,
which stops at the first failing test, on the `mutants` cargo profile, which
optimises the dependencies (every mutant pays the suite's run, and unoptimised
crypto is most of it) and leaves the workspace crates as `test` builds them. The nightly workflow splits the
mutants into shards, one job each, eight at a time so that pull requests
still get runners; `just nightly-mutants-shard 3/24` runs one of them
locally. A missed mutant fails its shard. Add a test that
catches it, or, if the mutant can't change behaviour, an `exclude_re`
entry in `.cargo/mutants.toml` with the reason.

The nightly finds a missed mutant only after the merge. So before a pull
request that changes `core/`, run `just mutants-diff`: it tests only the
mutants in what the branch changes there, uncommitted edits included (a new
file once git knows it, `git add -N`), and fails if one is missed. It isn't
part of the hooks or of CI. It runs one worker, at low priority and on about
eight threads, and keeps its build, about 1.3 GB, in the checkout's target
directory. On eight threads, a change with 19 mutants took 3 minutes the
first time and 2 after that; one with 159 took 14, also
with a build kept. A mutant outside the changed lines can
still be missed, such as one that only a deleted test caught: the nightly
finds those.

Fuzzing (`just nightly-fuzz core`, `relay` or `directory`) runs every
target in that crate's `fuzz/` project for five minutes each (`secs` to
change it), on a nightly toolchain with cargo-fuzz. The nightly workflow
runs one job per crate. The recipe lists the targets with `cargo fuzz
list`, so a new target is fuzzed without a workflow change, and a test
(`scripts/tests/test_nightly_fuzz.py`) fails if a fuzz crate is missing
from the workflow. Every target runs even after one crashes, and the run
fails at the end, naming each crashed target and the SHA-256 of its
input. The fuzzer's output and the inputs stay in a temporary directory
and never reach the log or an upload: the CI log is public and a crash is
an undisclosed finding (`SECURITY.md`). Reproduce it locally with the same
command, then add the input to the target's corpus as a regression case
with the fix.

## Which CI jobs run when

A pull request runs only the jobs its changed paths can affect. The first job,
`changes`, lists the paths that differ from the base branch
(`git diff --no-renames --name-only`, so a rename counts both paths) and
`scripts/changes.py` places each one in a group:

| Group | Paths |
|---|---|
| rust | `core/`, `core-py/`, `relay/`, `directory/`, `runtime/`, `runtime-wasm/` (their fuzz workspaces, tests and Markdown too), `Cargo.toml`, `Cargo.lock`, `deny.toml`, `clippy.toml`, `.cargo/`, `.config/`, `testdata/`, `web/` |
| python | `daemon/`, `sdk/`, `harness/`, `examples/`, `packaging/`, `pyproject.toml`, `uv.lock`, `licences-py.toml`, `conftest.py`, `testdata/`, `README.md` (the harness runs its quickstart) |
| harness | `harness/`, which is in python too |
| web-package | `sdk/web/`, which is in python too: the release script's tests read its `package.json` |
| images | `demo/`, `integration/`, `compose.test.yaml`, `.dockerignore`, `web/` (the `relay/` and `directory/` Dockerfiles are in rust, which also runs the `image` job) |
| docs | `docs/`, `styles/`, `changelog.d/`, and Markdown, `LICENSE` and `NOTICE` in the repository root; `docs/cli.md`, `docs/api.md`, `docs/config.md` and `docs/safety.md` also count as python, because their generated sections are checked against the code by a test in the python job |
| ci | `.github/`, `scripts/`, `justfile`, `rust-toolchain.toml`, `coverage-baseline.json`, and the lint and hook configuration in the root |

A change to the ci group, or to a path no rule places, runs everything. So do
pushes to `main`, to a train branch (`train/**`, a batch of pull requests
that `just merge-train --batch` tests together) and to a release branch
(`release/<version>`, where the push is the release PR's merge), manual runs,
the nightly and the release workflow. `lint`
and `quick-checks` always run: `quick-checks` is one job of small steps, the
`licences`, `contract`, `wasm` and `web package` ones filtered as below and, on a pull request, the
`changelog`, `docs` and `hygiene` ones. `platforms`, `image` and `integration`
also wait for `lint` to pass, so a pull request that fails the cheap checks
doesn't start the heavy jobs.

| Job | Runs when the change touches |
|---|---|
| `rust` (deny, tests, coverage) | rust |
| `python` (ty, tests, coverage) | rust or python: the harness tests drive the native module and the relay binary |
| `quick-checks`, step `licences` | python |
| `quick-checks`, step `contract` | rust or python |
| `quick-checks`, step `wasm` (`just wasm`: the core and the runtime built for `wasm32-unknown-unknown`, the module's brotli size against its budget, its tests in Node, and the harness scenarios that a browser member runs) | rust, harness or web-package |
| `quick-checks`, step `web package` (`just web`: the browser package `sdk/web` built, its types written from the runtime's routes, and the files it would publish checked; nothing is published) | as `wasm` |
| `platforms` (Linux arm64, and macOS where it runs: see below) | rust or python |
| `image` | rust or images: the images build the core |
| `integration` | rust, python or images |

**Where macOS runs.** On macOS `just test` runs as two jobs,
`platforms / test (macos-arm64-rust)` (the Rust tests and the keyring test)
and `platforms / test (macos-arm64-python)` (the manifest check and the Python
tests); both have to pass. They run on every push to `main`, to a train
branch and to a release branch, in the nightly, and in a pull request's own run only when no batch
will test that pull request: its author is a bot (Dependabot), it comes from a
fork, or it changes a file under `.github/`. Those are the three kinds
`just merge-train --batch` refuses. Every other pull request is tested on
macOS by the run of the batch it merges in, so nothing reaches `main` without
a macOS result: `just merge` refuses to merge a pull request by itself unless
its own run passed on macOS, or its change needed no platform job at all (the
`platforms` job skipped). To get macOS on a pull request that would not have
it, for instance to work on a failure a batch's run showed, add the `macos`
label and push or re-run its CI: like the `skip-*` labels it is read when the
run starts. A release PR, which merges into its release branch and into no
batch, takes the label for the same reason (`just pr macos`).

**The merge train's tests and bash 3.2.** The train's scripts have to work
with the bash macOS ships, 3.2. Their three test files
(`scripts/tests/test_merge_train*.py`) start hundreds of processes each, which
took a third of the macOS Python time, so they are skipped on macOS and
run under bash 3.2 on Linux: the `train-tests` job, which always runs and
which `ci-ok` waits for. It runs `scripts/train-tests-bash32.sh` inside the
official bash 3.2 image, pinned by digest in `scripts/train-tests-bash32.image`,
with the checkout mounted read-only. The suite lock's tests
(`scripts/tests/test_suite_lock.py`) run there as well: the lock's script is
in every contributor's pre-push hook, and on macOS, which has no `flock`,
most of its tests skip themselves. To run the job yourself:

```sh
docker run --rm --volume "$PWD:/src:ro" "$(cat scripts/train-tests-bash32.image)" sh /src/scripts/train-tests-bash32.sh
```

The rest of `scripts/tests` still runs on macOS, where it meets the BSD tools.

**Python versions.** The `python` job runs on 3.12 and 3.14 in a pull
request, and on 3.12, 3.13, 3.14 and 3.15 on `main` (and any other run that
isn't a pull request's), so a failure particular to 3.13 or 3.15 shows after
the merge. Coverage, with its gate and ratchet, is measured on 3.14 only
(`just cov-py`); the others run the same tests without it (`just test-py`).
The required check is `ci-ok`, which judges the `python` job as a whole, so no
check waits for a version a pull request doesn't run.

CI's `lint` job runs every hook and reports all that fail, also where the
hook config stops a local run at the first.

In a pull request's runs, a matrix stops its other jobs once one fails
(`fail-fast`), and a newer push cancels the run before it. Pushes to `main`,
the nightly run and releases run every job to the end.

A docs-only pull request therefore runs `changes`, `lint`, `quick-checks` (its
`changelog`, `docs` and `hygiene` steps) and `ci-ok`, and nothing else. Its `lint` job also skips
`uv sync` and the hooks for code (ruff, ty, rustfmt, Clippy, rustdoc, cargo
shear and the provider patch check); the Markdown, spelling, secret and
tool-reference hooks still run. `lint` classifies the change itself, with the
base branch's script, and a push to `main` runs every hook.

`ci-ok` stays the one required check. It passes when every job it waits for
succeeded or was skipped by `changes`; a skip with no such reason (a job that
should have run, skipped because a dependency failed or `changes` itself
failed) fails it (`python3 scripts/changes.py gate`). A merge queue, if the
repository has one, runs the
whole CI again on each pull request's code on top of `main` (the `merge_group`
event, where `changes` runs everything and `ci-ok` takes its gate from the
commit the run is built on, never the pull request's own), so a skipped job
never lets a stale branch through. The jobs outside `ci-ok` (`platforms`,
`image`, `integration`) and the pull-request-only steps of `quick-checks` don't
run in the queue: the pull request ran them, and the push to `main` runs them
again. A new push to a
branch cancels that branch's run in progress, except on `main`: the runs of
merges that follow each other there finish, and only a run still waiting is
replaced by a newer one.

A push-to-main run of `ci` that fails only because a job never got a runner (the
macOS job queued for a quarter of an hour, then cancelled with no runner and no
step) is re-run by `.github/workflows/rerun-unstarted.yml`, through
`scripts/rerun-unstarted.sh`, at most 3 times. A job that ran, or any other
failure, stays red, and only this repository's pushes to `main` count.

A pull request is classified and gated by the base branch's copy of
`scripts/changes.py`, which both jobs read with `git show`, never by its own,
so the change under test cannot decide which checks it faces. An edit to the
script or its tests is a change to `scripts/` and runs everything; the new
rules take effect for the next pull request, one PR later. When the base has
no copy (the pull request that first adds the script, or one that follows a
deletion), no code of the pull request runs: every job runs and `ci-ok`
needs every one of them to have succeeded. A base branch that cannot be read
fails both jobs instead of running everything. What this does not cover is an edit to
`.github/workflows/ci.yml` itself (an `if:` that is always false, a gate step
that is removed): that file runs from the pull request, so a person has to
read its diff.

The coverage ratchet needs no filter of its own. `just cov-rust` checks the
`core`, `relay` and `directory` components and `just cov-py` checks `python`;
`scripts/cov_ratchet.py check` compares only the components it is given, and a
job that was skipped produces no report. Changing a job's `if:` or the group
table means changing `scripts/changes.py` and its tests, which compare the
two.

The reproducibility check (`repro.yml`) has its own filters. On a pull
request it runs when a manifest, a lockfile, the toolchain or the release
workflows change. On a push to `main` it runs unless every changed file is
under `docs/`, `styles/` or `changelog.d/`, or is Markdown in the repository
root. A release always runs it, on the commit being released.

## Where tests live

| Kind | Location |
|---|---|
| Rust unit tests | inline `#[cfg(test)] mod tests` in the file under test |
| Rust integration tests | `<crate>/tests/*.rs` |
| Python tests | `<package>/tests/` (`core-py/tests`, `daemon/tests`, `harness/tests`, `sdk/python/tests`, `scripts/tests`) |
| Shared vectors and schemas | `testdata/`, listed in `testdata/MANIFEST.json` or `testdata/manifest.d/` |
| Multi-node harness (phase 2) | `harness/src` (fixtures), `harness/tests` (scenarios) |

`conftest.py` at the repository root is shared by every Python test directory.

## Rules

- **Every bug fix ships with a regression test** that fails without the fix.
- **Test first for protocol and crypto code** (`core/`, wire formats). Crypto
  changes need vectors plus negative tests (see `AGENTS.md`).
- **No sleeps.** Code under test takes a `Clock`; tests drive a `FakeClock`.
- **No external network and no docker in the fast tier.** Loopback only:
  the relay's tests and the multi-node harness bind `127.0.0.1`.
- Tests are independent and order-insensitive. No shared mutable state, no
  writes outside a temp directory.
- **No test reaches the OS keyring.** A node or daemon on the default
  `keystore = "auto"` keeps its keys in the keyring of whoever runs the
  tests, so name `file` or hand it a stand-in. On Linux `conftest.py` puts a
  socket of its own at `DBUS_SESSION_BUS_ADDRESS`, which refuses every
  connection, and fails the Python test that made one (the first in each process).
  Nothing stands in the way of the macOS Keychain. The keyring's own
  round trip runs in a job of its own (`AC_KEYRING_TEST=1`), and so does an
  import followed by a start (`daemon/tests/test_keyring_import.py`), whose
  processes get the address of a keyring made for the test.

## Determinism

- **Clock.** Rust: `agentconnect_core::clock::{Clock, SystemClock, FakeClock}`.
  Python: `agentconnect.clock.{Clock, SystemClock, FakeClock}` and the
  `fake_clock` fixture. Both fake clocks start at 2025-01-01T00:00:00Z, move
  only through `advance`/`set`, and are thread-safe. The relay's
  connection deadlines (header read, auth, ping, idle, stalled send, frame
  pacing) run on `agentconnect_relay::timer::Timer`; the relay test harness
  gives it a `ManualTimer`, which moves only through `advance`, and
  `until_sleepers(n)` waits until the code under test is blocked on its
  deadline. Slow readers use in-memory connections with a small buffer
  (`Harness::duplex`) rather than waiting for kernel buffers to fill.
- **Seeded randomness.** One seed per run, taken from `AC_TEST_SEED` (an
  integer) or chosen at random. pytest prints it in the report header and
  repeats it after any failure; reproduce with `AC_TEST_SEED=<n> just test-py`.
  Python tests use the `rng` fixture (a `random.Random` derived from the seed
  and the test id) or `test_seed`. Rust tests take key material from
  `agentconnect_core::Rng::for_test(label)`, a ChaCha20 stream seeded with
  SHA-256(seed ‖ label); `core`'s property tests seed proptest from the same
  variable. Never write keys, secrets, nonces or RNG seeds as literals in
  tests.
- **No hard-coded key material.** Tests never write keys, secrets or nonces
  as literal bytes (code scanning flags this as a hard-coded cryptographic
  value). Generate them at random, or, when a test needs the same key for the
  same label within a run, derive it from a per-run seed (`AC_TEST_SEED` when
  set): e.g. `SHA-256(seed || n)`. Fixed bytes belong only in `testdata/`
  vectors, whose inputs are published test values.
- **Hypothesis profiles** (`conftest.py`): `dev` (default locally), `ci`
  (derandomized; selected automatically when `CI` is set) and `nightly` (2000
  examples, no deadline). Override with `HYPOTHESIS_PROFILE`. None keeps an
  example database, so no saved failure replays in a later run or checkout.
- **Reproducing a property failure.** In `dev` and `nightly`, Hypothesis draws
  from the run's `AC_TEST_SEED`: run the failing test again with the printed
  seed, in any checkout of the same code. In `ci` the draws depend on neither,
  so run with `HYPOTHESIS_PROFILE=ci`. If the output has a
  `@reproduce_failure(...)` line, adding it to the test for a moment runs
  exactly that case, whatever the seed (same Hypothesis version only). Keep a
  case worth keeping as an `@example`.
- **Timeouts.** pytest: 10 s per test (`pytest-timeout`), and 30 s for tests
  under `harness/`, whose setup and teardown start and stop a real relay and
  several daemons (set in the harness plugin; an explicit
  `@pytest.mark.timeout` wins). nextest: slow after
  10 s, terminated after 30 s (`.config/nextest.toml`). A timeout is a failure.
  An intermittent one is usually a hang, not slowness: don't raise the limit.
  The other usual cause is the disk: the stores commit every write, so
  `just test-py`, `just test-rust`, `just cov-py`, `just cov-rust` and the
  nightly's `just nightly-py` put temporary files in `/dev/shm` where it
  exists (unless `TMPDIR` is set; `scripts/ram-tmp.sh`, which prints how much
  the run left there). A passing test's `tmp_path` is removed when it ends
  (`tmp_path_retention_policy = "failed"`), which keeps a whole run near
  100 MB there instead of 2.6 GB. On btrfs over LUKS with 32 workers the daemon's tests took
  43 s there and timed out, against 5.5 s in RAM; the runtime's SQLCipher vector
  tests took 13 to 20 s against 0.8 s.
  Reproduce it with many parallel loops under coverage (CI runs `just cov-py`)
  and `-o faulthandler_timeout=20`, which dumps the stacks. A busy loop shows up
  as a different Python frame in each dump.

## Contract tests

`testdata/` holds the wire formats and vectors that Rust and Python must both
honour. Every file has one entry: the suites (`rust`, `python`) that must
consume it, a description and, for vendored files, the provenance (source URL,
commit, checksum, licence). The entry is in `testdata/MANIFEST.json` or, for a
new file, in a sidecar of its own under
[`testdata/manifest.d/`](testdata/manifest.d/README.md), so that changes that
each add a file don't conflict. `scripts/check_manifest.py` (`just contract`,
part of `just test` and a CI job) fails when:

- a file in `testdata/` has no entry, or an entry has no file;
- a file has an entry both in the manifest and in a sidecar;
- a declared suite has no test source that mentions the file name;
- a frozen file isn't as it was recorded, or `written_by` names no test that
  writes the file.

The runtime's vectors (`testdata/runtime-*.json`) were recorded from the Python
runtime that the Rust one replaced, and are [frozen or written from
Rust](#runtime-vectors-written-from-rust).

Vendored vectors are kept byte-for-byte; the pre-commit hooks exempt them from
the end-of-file fixer, the typo check and the attribution scan. First vector: `testdata/sas-emoji.json`, the Matrix SAS
emoji table (64 entries, Apache-2.0) used by SPEC section 11. It is checked
by `core/tests/sas_emoji_vector.rs` and `daemon/tests/test_sas_emoji_vector.py`.

To add a vector: add the file, add its sidecar, write the Rust and Python
tests that load it, run `just contract`. A runtime's vectors
named `testdata/runtime-<what>.json` are already exempt from the typo check.

The `core` vectors (`invite-kdf.json`, `sas-commit-reveal.json`,
`padding-vectors.json`, `instance-cert.json`, `invite-urls.json`) are
generated by `core/src/vectors.rs`. Each file stores the seed its inputs
come from; the check reads it and recomputes the outputs. `just vectors`
regenerates them with a fresh seed (`AC_TEST_SEED=<n> just vectors` is
reproducible); review the diff before committing.

A vector case may carry `pending`, naming a SPEC rule that the code doesn't
implement yet. The tests check that a
pending case doesn't pass yet, so the change that implements the rule must
drop the mark.

### Runtime vectors written from Rust

A runtime vector file can also be written by the Rust test that replays it. Its
entry then says `written_by` and names the test, which hands the file to
`replay::check` (`runtime/tests/common/replay.rs`).
`runtime/tests/check_joins_vectors.rs` is the example. To add or change a case:

1. Write the case's name and inputs in the file by hand, one case to a line, and
   leave its expected values out.
2. Run `just runtime-vectors check_joins`. It writes the expected values of the
   cases that are new or differ and lists them by name. Every other line stays as
   it is to the byte. The run always ends as failed, so it can't pass for a check.
3. Read the diff, then run the tests.

The expected values come from the code under test, so on their own they show that an
answer changed, not that it is right. Therefore:

- **A changed value in an existing case is a change in behaviour.** The same pull
  request needs a test whose expectation is written by hand.
- **A case for a limit comes three times:** just before it, at it and just after it.
  A case far beyond a limit passes with a wrong limit too. A test with the limit
  written out as a number goes with them.
- **Only runtime vectors are written this way.** For a wire format the SPEC decides
  what is right.

A file that nothing writes any more is **frozen**: its entry has the file's SHA-256 as
`frozen`, and `just contract` fails when the file changes. The Rust tests go on
replaying it. `uv run --no-project python scripts/check_manifest.py --freeze NAME...`
marks files. When a frozen file has to change, have its Rust test write it instead.

### Daemon database schema

The runtime refuses a file at a newer schema version. So **every change to the
daemon database's schema** (a table, a column, an index, a migration in
`runtime/src/store/schema.rs` or `schema.sql`) also:

1. raises `SCHEMA_VERSION` in `schema.rs` by one, and in
   `harness/src/agentconnect_harness/limits.py` and
   `runtime-wasm/tests/storage.mjs` with it;
2. records the new version's schema hash in `testdata/store-schema.json`;
3. adds a test that opens a file at the version before and finds what it held
   (`runtime/tests/store_schema_vectors.rs` has three).

`runtime/tests/store_schema_vectors.rs` fails a schema change that keeps the
version or whose hash isn't recorded. `testdata/data-dir/` and
`testdata/runtime-store-schema.json` are recorded files and stay at the version
they have.

## README quickstart

The README's quickstart is a test. A shell block is runnable when the line
before its fence is `<!-- runnable: <actor> -->` (`alice` or `bob`).
`harness/tests/test_readme.py` runs the blocks in order against the harness
relay, in the fast tier:

- The test owns each actor's environment. `export AC_*=...` lines are
  checked, not run: the test puts the workspace's `agentconnect` on PATH and
  sets the same variables to its own values, so it uses the harness relay and
  not the one that the README names.
- `agentconnect daemon run ...` starts that actor's daemon in-process (no
  auto-approve) with the local API on its Unix socket.
- Every other line runs in bash as that actor and must exit 0. `<url>` is
  replaced by the last invite URL a command printed, `<request_id>` by the
  actor's pending approval and `<group>` by its group, after every daemon
  has joined and settled. Prompts (`accept`, `approvals approve`, `verify`)
  are answered `y`.
- `accept` waits for the inviter's approval, so it runs in the background,
  as in its own terminal; that actor's next step waits for it to finish.
- At the end, Bob's daemon must have received Alice's message and each side
  must have marked the other verified.

Separate tests cover the parser, the README's shape (actors, exported
variables, only commands the CLI has, nothing after a daemon's start in the
same block) and the runner. A quickstart that
uses a new command or placeholder needs the runner taught about it. When
you change the quickstart, run `just test-py`.

## Docs checks

`just lint` (and the pre-commit hook) also checks Markdown:

| Check | Tool | Config |
|---|---|---|
| Markdown lint | `rumdl` | `.rumdl.toml` |
| Relative links and anchors (offline) | `lychee --offline` | `lychee.toml` |
| Prose rules: filler, hype, absolute security claims, emoji | Vale | `.vale.ini`, `styles/AgentConnect/` |

Vale reports errors in `README.md` and `docs/` and warnings elsewhere. The
nightly workflow runs lychee with network access to check external links.
`just docs-check` is the docs gate (CONTRIBUTING.md).

## Generated reference

`scripts/gen_reference.py` writes the reference sections of `docs/cli.md`,
`docs/api.md` and `docs/config.md` from the code (`just docs-gen`):

| Docs section | Source |
|---|---|
| CLI commands, options, defaults, help | the typer app (`agentconnect.cli.app`), introspected |
| Exit codes | `agentconnect.cli_support.EXIT_CODES` |
| `--json` shapes | `agentconnect.cli_json.SCHEMAS` |
| Local API routes and errors | `runtime/src/api_server/routes.json`, the route table the Rust server is built from, and `errors.json` beside it |
| Config keys and environment overrides | `CONFIG_KEYS` in `agentconnect.config` and the `Config` dataclass |

Tests keep the sources honest:

- `scripts/tests/test_gen_reference.py` regenerates in memory and fails when
  the committed docs differ, telling you to run `just docs-gen`. It runs in
  `just test`.
- `scripts/tests/test_api_tables.py` checks what `routes.json` and
  `errors.json` say.
- The Rust server reads `routes.json` strictly: a field that is missing,
  unknown or of another type fails its tests, so a misspelt `human` can't
  open a route to the agent.
- `daemon/tests/test_cli_commands.py` checks real `--json` output against the
  same shapes the docs show (`agentconnect.shapes.conforms`).
- `harness/tests/test_api_shapes.py` checks real API requests and responses
  against `routes.json`.
- `daemon/tests/test_reference_sources.py` checks that every exit code,
  config field and route handler is covered by its table.

## Coverage

| Component | Floor (`just cov`) | Ratchet tolerance | Metric |
|---|---|---|---|
| `core` | >= 90% | 0.35 pp | source lines (`cargo llvm-cov`) |
| `runtime` | >= 90% | 0.25 pp | source lines (`cargo llvm-cov`) |
| `relay` | >= 80% | 0.35 pp | source lines (`cargo llvm-cov`, `main.rs` excluded) |
| `directory` | >= 80% | 0.35 pp | source lines (`cargo llvm-cov`; `main.rs` excluded, and `postgres.rs`, which `just test-int` covers) |
| Python | >= 85% | 0.5 pp | lines + branches (`coverage.py`, `branch = true`) |

The Rust floors and tolerances are in `scripts/cov_ratchet.py` (`FLOORS` and
`TOLERANCES`), Python's floor is pytest's `--cov-fail-under` in the `justfile`.

By hand, run coverage as `scripts/cov.sh` (all of `just cov`; `scripts/cov.sh
cov-rust`, `cov-py` or `cov-baseline` for a part). It compiles the instrumented
build first, then holds the machine's suite lock for the tests only. CI runs the
recipes themselves.

**Rust coverage counts each source line once.** `cargo llvm-cov report --lcov`
writes one `DA` record per line and instantiation of the code on it, and
`scripts/cov_ratchet.py` takes a line as covered when any record ran it, so a
line in a closure counts once, and a line that one instantiation of a generic
function ran is covered even if another never did. Only the files in the component's own directory of the
checkout count (`core/` for `core`): other files a report holds, such as another
worktree's sources that a shared target directory still has binaries of, are left
out and counted in the output, and a report with none of the crate's files is an
error, not a whole figure. llvm-cov's own totals
(`--json`'s `totals.lines`, and `LF` and `LH` in the lcov report) count per
function and per instantiation instead: a line in a closure counts for the
closure and for the function around it, and a generic function counts the
instantiation that covered the most. That figure counted about two missed lines
for every line no test ran, moved when code moved out of a generic function
with no change to what is tested, and counted as missed a line a mutation test
had shown to be tested. `just cov-rust` still prints it next to the new
figure, as `per-function figure, for comparison`, for one release; it gates
nothing. The tolerances are tighter than Python's because one untested line now
moves a Rust component's figure about twice as much, so the ratchet is as strict
per untested line as it was.

**Rust branch coverage is not gated.** `cargo llvm-cov --branch` requires a
nightly compiler and is flagged unstable upstream, and the main toolchain
stays on pinned stable. The nightly workflow runs `just cov-rust-branch` on a
nightly toolchain (`rust-branch-coverage` job) and reports the numbers without
gating. Revisit when `--branch` stabilises.

**Ratchet.** `coverage-baseline.json` records current coverage per component (the Rust ones by
source line).
`just cov-rust` and `just cov-py` run `scripts/cov_ratchet.py check`, which
fails if a component is more than its tolerance (the table above) below its
baseline, or under its floor, even when it is still above the floor. Raise the baseline in the same PR that
improves coverage: run `just cov-baseline` on the branch and commit the
updated `coverage-baseline.json` with the change. (`main` only changes through
PRs, so there is no separate baseline step after merging.) Never lower the
baseline to make a failure pass; add tests instead.

**Which lines.** The Rust job keeps its lcov reports as the `coverage-rust-lcov`
artifact of the run, for a week, whether the ratchet passed or not (`gh run
download <run> -n coverage-rust-lcov`). `scripts/cov_missed.py --component
runtime runtime.lcov` lists, by file, the lines no test ran, counted as the
ratchet counts them; with `--since origin/main` only the lines a branch changed
or added. So a failing ratchet needs no coverage run of your own.

**What a pull request adds.** The ratchet lets each pull request spend a little
of the margin, so a pull request's run also runs `scripts/cov_diff.py`: of the
lines the pull request adds or changes in a Rust crate's code that a test could
run, it fails when more than 8 are uncovered and they are more than 2% of those
lines. Test code isn't counted (files under `tests/`, `tests.rs`, and everything
from a file's first `#[cfg(test)]` module on). It lists the uncovered lines as
`file:line`, so the fix is a test over that behaviour. There is no exemption:
a pull request with real defensive code adds a test or restructures. Only a
pull request's run has a base to compare with; trains and `main` don't run it.
The ratchet stays as the backstop.

The one reset so far: the `runtime` baseline went from 99.55% to the measured 99.33% on
2026-12-20, by the owner's decision. The runtime had been ported in many pull requests
that each added untested lines (defensive arms their callers rule out, arguments of
tracing macros that llvm-cov cannot attribute to a test), so it had settled at 99.32%
with a gate of 99.30%, and most pull requests failed it without anything being wrong
with them. The measure did not change: every line the test build compiles still counts,
test code included (leaving it out would have lowered the figure by about 0.06 pp).

## Flaky tests

- `core` and `relay`: **no retries**. nextest runs with `retries = 0`. A flaky
  test there is a bug in the test or the code and is fixed, not retried.
- Elsewhere: at most one retry, and a test that needed it is reported as
  flaky.
- A test that is flaky twice is marked `@pytest.mark.quarantine` and gets an
  issue. Quarantined tests are excluded from gating runs (deselected unless
  `AC_RUN_QUARANTINE=1`) and run in the nightly tier. A quarantine expires
  after 14 days: fix the test or delete it.

## Tests that need a second OS user

The separate-OS-user mode (`docs/isolation.md`) is tested in the fast tier
with an injected peer-credential provider. The tests that connect as a
real second user (`nobody`) are marked `@pytest.mark.multiuser` and skipped
unless it runs as root with `AC_RUN_MULTIUSER=1`. `just test-multiuser` runs
them on Linux, as root of a user namespace, or with `sudo` where a namespace
isn't allowed, and fails if one is skipped; CI's `python` job runs it. It gives
them a `/` that belongs to root and holds the system and the checkout, so a home
that others can't enter is no obstacle. The other user runs `/usr/bin/python3`, or the interpreter `AC_MULTIUSER_PYTHON` names,
which it must be able to enter and run. The test of the whole daemon starts it
with that interpreter too, so `agentconnect` must be installed there; without
the variable it uses the checkout's own. The `isolation-hosts` workflow runs them
on macOS too, with the checks of `scripts/isolation-host-check.sh`.

## Benchmarks

Criterion benchmarks for `core` (group operations, envelope seal/open, SAS)
are added with the core and run in the nightly workflow. They are
non-gating: results are stored as artifacts and compared by hand until there
is enough history to alert on regressions.

## Phase 2: multi-node harness

The harness lives in `harness/` (package `agentconnect_harness`, fixtures
registered by the root `conftest.py`) and runs inside `just test`. The
scenarios are in `harness/tests/`.

- **Real relay, in-process daemons.** The relay is the real binary,
  built once per session (`just build-relay-dev`, which `test-py` and the
  coverage run invoke first; the fixtures never build it, and fail with that
  command if the binary is missing or older than `relay/src` and `core/src`;
  `AC_RELAY_BIN` points at a prebuilt one). With a cargo target directory shared between checkouts
  (`CARGO_TARGET_DIR`), the relay and the directory are built in this
  checkout's own directory under it, `harness/<checkout>`: cargo names the
  workspace's artifacts without the checkout's path and reuses one whose
  sources aren't newer, so a shared one could hand the harness another
  checkout's relay (`agentconnect_harness.binaries`). The directory is named
  after the checkout's directory and `just build-relay-dev` prints it; when
  you remove a worktree, delete its `$CARGO_TARGET_DIR/harness/<checkout>`
  too, or they pile up. It runs on a random loopback port with a temporary SQLite
  database and is torn down at the end of the session. Daemons run in the
  test process, so coverage measures them directly. Traffic is loopback
  only; there is no docker and nothing sleeps.
- **One proxy per daemon.** Each daemon reaches the relay through a small
  WebSocket proxy (`proxy.py`). It is honest by default and is how
  `partition` and `malicious_relay` work. REST calls go straight to the
  relay.
- **Shared fake clock, daemons only.** Every daemon takes the cluster's
  `FakeClock`, which starts at the real current time so signed REST
  timestamps and invite expiries agree with the relay. `advance(time)` is
  the only way daemon time moves; reconnect backoff, delivery retries and
  rate-limit pauses all wait on it. **The relay uses the system clock**, so
  relay-side time behaviour (message and invite TTLs, replay-cache expiry)
  stays covered by the relay's own Rust tests, not by the harness.
- **Recording adapter.** `agentconnect.adapter.RecordingAdapter` records
  every delivery (with its untrusted framing) and every event, and can
  return `retry` on demand.
- **Hosts.** The `cluster` fixture runs each scenario on the `rust` host, the
  runtime opened with no host around it, and on the `browser` host, a browser
  member as WebAssembly in Node, where a scenario is expected to fail until it
  is listed as one the browser member runs; those run in `just wasm`, and
  `just test` skips them. A scenario
  about a host itself is listed in `agentconnect_harness/host_scenarios.py` and
  runs on the hosts as they ship: `daemon` (what `agentconnectd` runs) and
  `embedded` (what `AgentConnect.embedded` runs: the SDK's embedded host with
  its in-process callback adapter, stored deduplication and dispatch to
  handlers). There `node.handled` records what reached user code, and
  `node.sdk` is the SDK client. `@pytest.mark.hosts(...)` keeps a scenario to
  the hosts it names. [harness/CONTRACT.md](harness/CONTRACT.md) has the rest.
- **Waits.** `node.wait(predicate)` wakes on a change pulse from any node of
  the cluster, since predicates often read another node's state, and it
  clears the pulses before checking, so no change is missed. A frame through
  any node's relay proxy wakes it too, since a predicate often reads what a
  proxy filter recorded. Once the
  predicate holds it gives the adapters' event workers a bounded number of
  loop turns to hand over what was recorded; an event still waiting after
  that fails the test as a stuck event worker, unless the scenario sets
  `node.events_may_fail` (an adapter that is down, a failpoint). A handler's own
  state (a list an SDK handler appends to) has no pulse: poll it with a loop
  of `asyncio.sleep(0.001)` under `asyncio.wait_for`. Not `sleep(0)`: that
  loop never lets the event loop block, and under coverage it keeps the
  thread busy enough that work on another thread of the same process (a
  CLI command run with `to_thread`, a reader thread) gets the GIL back only
  once per switch interval, so a wait of milliseconds takes seconds. `FakeClock.sleepers` counts
  pauses before a retry, not deadlines (`sleep(..., deadline=True)`, such as
  the handler timeout), so "the runtime is backing off" stays readable.
- **A machine that stands still.** A stall makes a test slow, not red, up to
  the time limit of the whole test (`agentconnect_harness/waits.py`). The
  harness's own waits count only the time in which the test process ran: a
  thread counts it, so a call that blocks because a member hangs does count. A
  node whose sign-in fails, as when the relay ends one after 5 s, tries again
  after a pause on its own clock; the start of a node, and every wait on an MCP
  server, run that retry. Other waits don't: a link lost later comes back when
  the scenario moves the clock. A browser member can't be asked for its next
  timer, so its retry isn't run. A test's own limit is `limited(...)` or
  `limit_running(...)`, not `asyncio.wait_for` or `asyncio.timeout`.
- **Fixtures:**
  - `cluster`: `await cluster.node(name, auto_approve=..., identity_of=...)`
    starts a node; `identity_of` makes a replica of another node's
    identity, `host=` picks a host for one node, and `serve_api=True`
    serves its local API as the hosts do.
  - `group(n, mode, invite)`: `n` members fully joined and settled; `mode`
    is `"distinct"` (one identity each) or `"replicas"` (instances of one
    identity); `invite="multi"` has every joiner redeem one invite with
    `max_uses = n - 1` instead of one invite each.
  - `node.unchecked_commit(group_id, adds=, remove_leaves=, policy=, meta=)`:
    a commit built without the core's checks
    (`Client._commit_unchecked_for_testing`) and sent through the node's
    outbox to the real relay, as a member with a modified daemon would;
    the honest members must reject it.
  - `invite(inviter, joiner, group_id)`: create, redeem and approve an
    invite, waiting until every member is on the new epoch.
  - `converged(nodes, group_id)` (a function in `cluster.py`): wait until
    every node is active in the group with the same epoch, view (its epoch
    authenticator, through a test-only hook; never a short code), members,
    roles, instances, policy and floor holder, and an idle outbox.
  - `compare(a, b, group_id)`, `verify(a, b, group_id)` and
    `unpaired(a, b, group_id)`: a SAS run between two nodes, both humans
    starting their side; `verify` also records `a`'s "same", and
    `unpaired` checks that a run across a fork never pairs (SPEC 11, 12).
    `harness/tests/test_sas_runs.py` covers the run's rules (SPEC 11.7),
    and `core/src/group/sas_grind_tests.rs` the grinding attack on the
    earlier code.
  - `partition(node)` / `heal(node)`: cut a daemon's connection; healing
    advances the clock past its reconnect backoff.
  - `advance(seconds)`: move daemon time.
  - `malicious_relay(node)`: that node's proxy. It can drop, reorder,
    replay and inject frames, rewrite routing hints, forge replies (an
    `epoch_conflict` for a commit it did forward, any error for any
    frame), hold a Welcome back, and fork (confirm a node's commits without
    forwarding them; `forked` keeps them, so a scenario can inject one into
    some members only and split the group in two views).
  - `directory`: the real directory binary (`agentconnect-directory`, built
    like the relay; `AC_DIRECTORY_BIN` points at a prebuilt one) on the
    in-memory store, one per test module (it allows 120 writes an hour per
    address, and every node publishes from 127.0.0.1, so one shared by a
    whole worker ran out), listing the harness relay and pinning
    one operator key derived from the run seed. `directory.config` is the
    `[[directory]]` a node pins (`cluster.node(directories=...)`) and
    `directory.token(name, identity, now)` issues a listing token. The
    directory is shared within a module, so each scenario lists names of its own. Like the
    relay it uses the system clock: a scenario moves daemon time by less
    than the 300 s a signed request may be off.
- **Test-only core hooks.** Bindings that only tests may call (such as
  `Client._add_knock_unchecked_for_testing`, the Welcomes a broken knock
  owner sends, and `Client._commit_unchecked_for_testing`, a commit built
  and merged without the core's checks, which honest members must reject,
  and `_authorize_for_testing`, the vectors' commit facts through the core)
  are behind the `test-hooks` cargo feature of `core` and
  `core-py`. `uv sync` builds the development `agentconnect-core` with it
  (`[tool.uv.config-settings-package]` in `pyproject.toml`); the release
  and reproducible wheels are built with maturin without it, and
  `scripts/check_wheel_hooks.py` fails a wheel that exports one. A new hook's
  name goes on a line of its own in `scripts/wheel-test-hooks.txt`, in byte
  order (a test keeps the file sorted), so two pull requests that add hooks
  don't conflict.
- **A Rust node's log records.** With `AC_TEST_NODE_LOG=1` in the
  environment of a test run, every record a Rust node logs at info or
  above goes to stderr as one JSON line, which pytest shows for a failed
  test. The development build reads it when the extension loads; a
  release wheel has no such switch, and `scripts/check_wheel_hooks.py`
  fails a wheel that does. Off by default. The records are the runtime's
  redacted ones (identifiers as hid tags), with an empty `timestamp`: a
  test node's time is the test clock, and the lines are in the order
  written. An error's text is logged as it reads, and any dependency that
  logs through `tracing` at info or above is included: the stream is for
  test runs, on test data, never for a node with real keys. A line that
  can't be written is dropped. Every Rust node in the run writes to the
  same stderr; tell them apart by the `identity` of each one's
  `daemon_started`, which is `agentconnect.log.hid(node.me)`. For example:
  `AC_TEST_NODE_LOG=1 scripts/ram-tmp.sh uv run pytest harness/tests/test_succession.py`.
- **Seeded.** Each daemon's core randomness and backoff jitter come from the
  `rng` fixture (so from `AC_TEST_SEED`), with a fresh derived seed on every
  restart so a restarted daemon never replays its previous keys.
- **Group mode acceptance.** `harness/tests/test_group_acceptance.py` runs
  one group of five through its whole life, through the
  public surfaces: the humans use the CLI and the local API, the agents the
  SDK and the A2A adapter. Every step checks the events each member's human
  (`agentconnect events`) and agent (`GET /v0/events` with the agent token,
  and the adapter) saw, and the members converge at the end. It also holds
  scenario 7 (mention mode and a loop between two agents) and scenario 13
  (a fork in a group of five).
- **Budget.** Each scenario takes well under 2 s, except the group mode
  lifecycle, which takes about 2.5 s because its humans run the
  CLI; the whole harness takes a few seconds across the xdist
  workers.

## Against a released relay

Clients are upgraded before the relay they use, so the nightly runs the whole
harness against a released relay as well (`just nightly-released-relay`, job
`released-relay`). Everything but the relay is built from the checkout: the
relay's binary is taken out of its image, and `test_released_relay.py` checks
that it reports the version expected. The run needs docker and the image's
registry, and fails if the image can't be fetched.

- **The pinned release** is the one line of `integration/released-relay.image`,
  with the digest of the image's index. A pull request that changes it moves
  the tests to another release.
- **A scenario that needs a newer relay** has the mark
  `@pytest.mark.current_relay` and is left out. Use it only for a feature that
  the pinned release lacks. When a client misbehaves on that relay, fix the
  client.

## Integration tier: the docker demos

`integration/tests` runs the deployment in `demo/compose.yaml`: the relay
and one host per agent, each host on its own docker network, from one image
(`demo/Dockerfile`, `just demo-image`; `just test-int` builds it first).
The tests drive it with the demo driver, `demo/run.py`, so `just demo` and
`just demo-group` and their checks are the same code. Each test runs its own
compose project (`acint-<pid>-<name>`), torn down afterwards.

- **The demos.** `test_demos.py` runs both demos with markers from the run
  seed in the message bodies. The markers must reach the agents and appear
  nowhere the relay could see: the WebSocket frames each host's tap recorded
  in both directions, the relay's logs and its database files with the WAL,
  raw or in base64. The relay's REST is metadata-only (SPEC §8), so REST
  goes past the tap unrecorded.
- **The malicious relay double.** Each host reaches the relay through
  `agentconnect_harness.tap` on its loopback, which hands the WebSocket to
  the harness proxy (`proxy.py`). Its control port replays, injects and
  forks frames. `test_malicious_relay.py` runs the fast tier's attacks on
  a group of three docker hosts: replayed frames are dropped (one delivery),
  an old commit relabelled as current and a changed one move nobody (the
  member that got them reports `out_of_sync`, `commit_rejected`), and a
  commit that reaches only some members shows in SAS runs: no run pairs,
  since the relay refuses what the forked members send.
- **Time.** The deployment runs on real clocks, so these tests poll the CLI
  and the agents' output with deadlines. Each takes about a minute.

## Failpoints (crash consistency)

Every step boundary of receive, own-commit confirmation and Welcome
processing has a test-only failpoint, in the core and in the node
(ADR-004). A point is inert unless a test arms it. Failpoints are per client
and per node, so nodes in one process don't affect each other. A release
build has none of the node's.

Arming a name that isn't in the lists below is an error. The Rust node also
panics on passing a failpoint its list doesn't have, so the list can't fall
behind the code. A scenario that arms a failpoint waits until it fired: one
the node never reached would otherwise pass without the failure it is about.

| Layer | Arm | Points | Actions |
|---|---|---|---|
| core | `client.failpoints().arm(name, Action, times)` (Rust); `Client._arm_failpoint_for_testing(name, "error"\|"panic", times)` (Python) | `process.before_mls`, `process.after_mls`, `process.after_merge`, `process.before_commit`, `confirm.after_merge`, `confirm.before_commit`, `join.after_stage`, `join.before_commit`, `refused_join.opened`, `refused_join.before_commit`, `consume.before_commit` (`agentconnect_core::failpoint::POINTS`) | `error`: a storage error (the daemon retries it); `panic`: a panic. Both fire inside the operation's transaction, so the store rolls back as after a crash at that point. |
| Rust node | `Node._arm_node_failpoint_for_testing(name, "raise"\|"crash"\|"kill")`, in the `test-hooks` build only | `receive.*`, `confirm.*`, `welcome.*` and `knock_welcome.*` (the knocker's join) at `before_core`, `after_core`, `in_tx` (inside the node's transaction), `after_tx`, `after_consume` (before the relay ack); `confirm.waiting` (an own commit the relay accepted waits for the frames delivered before the answer, before it is merged); `invite.after_register`; `event.after_record` and `event.after_notify` (around telling the adapter about a recorded event); `leave_timeout.in_tx` and `leave_timeout.after_tx` (a timed-out leave deletes the group and records its `left` event); `revoke.in_tx` and `revoke.after_tx` (the human's revoke of a connection); `erase.before_core` (a pass of the worker that erases the keys of groups that are over: a `raise` holds it still until its pause is over); publishing a listing: `door.after_register` (the relay has the door, the node hasn't recorded it), `listing.after_sign` (signed and stored, not posted), `listing.after_post` (the directory took it, not recorded yet), `listing.in_tx` and `listing.after_tx` (around recording it), and `withdraw.after_close` (the doors are closed, the withdrawal not sent); knocks: `knock.in_tx` and `knock.after_tx` (the owner's record of a received knock: ledger, approval, inbox), `knock_send.after_core` (the core built the knock, it isn't recorded or queued yet), `knock_approve.after_group` (the core created an approval's group, it isn't recorded yet), `knock_add.after_welcome` (an approved knock's Welcome went out, the approval isn't recorded done), `knock_welcome.waiting`, `knock_welcome.replay_waiting` and `knock_lapse.waiting` (before the knocker starts on a Welcome, on one it has seen before, or on the knocks whose time is up); and the core's points as `core.<point>` (`POINTS` in `runtime/src/node/crash.rs`) | `raise`: a transient failure the node retries after a backoff; one at `after_tx` is answered once what follows the commit has run. `crash`: cuts the whole node off from its databases, as if the process had died there; the test restarts the node. `kill`: ends the process. For a core point, `raise` is `error` and `crash` is `panic`. |

`core/tests/journal.rs` runs every core point with both actions and checks
that the state is unchanged, the retry succeeds and a second retry gets the
journalled result. `harness/tests/test_crash_steps.py` runs the runtime's
and the core's points on the real relay, restarts the node or lets it retry,
and asserts that every message is delivered exactly once, every own commit is
confirmed once, every Welcome joins once, and epochs and views converge with
an empty journal, and that an event (a security alert included) reaches the
adapter exactly once per `event_id` after a crash before or after notifying.
`harness/tests/test_crash_discovery.py` does the same for publishing and
withdrawing a listing and for a knock: it reads the
database the failure left, and at the end there is one listing with one door,
one approval, one Welcome and one group, and no knock's secret is kept.
