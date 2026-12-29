# Contributing

## Setup

You need [rustup](https://rustup.rs), [uv](https://docs.astral.sh/uv/),
[`just`](https://just.systems) and [prek](https://github.com/j178/prek)
(`uv tool install prek`), plus the Rust test and lint tools:
`cargo install --locked cargo-nextest cargo-llvm-cov cargo-deny cargo-shear
taplo-cli`. The Markdown hooks (rumdl, lychee, Vale) install themselves on
first run; Vale's hook needs Go.

```sh
just setup
```

`just setup` installs the pinned Rust toolchain (`rust-toolchain.toml`), the
Python workspace (`uv sync --all-packages`), and all git hooks via prek.

## Workflow

1. Branch from `main`: `git switch -c feat/<topic>`.
2. Commit using [Conventional Commits](https://www.conventionalcommits.org/).
   The `commit-msg` hook checks the type and scope. Scopes: `spec`, `core`,
   `runtime`, `relay`, `directory`, `daemon`, `a2a`, `mcp`, `sdk`, `web`,
   `policy`, `group`, `ci`, `docs`, `deps`.
3. Add a changelog fragment for a user-facing change:
   `changelog.d/<slug>.<section>.md` with one bullet (format and sections in
   [`changelog.d/README.md`](changelog.d/README.md)). Don't edit
   `CHANGELOG.md`; the release PR assembles the fragments into it.
4. `just pr` pushes the branch and opens a PR, titled with the first
   commit's subject. Use a Conventional Commit PR title; it becomes the
   squash commit. Labels go on the command line: `just pr skip-changelog`. For a
   branch stacked on another open PR's branch, the title and body come from the
   branch's own first commit (the one after the base PR's head), and
   `just merge` refuses a PR whose title another open PR also has. On a branch
   you rebased or amended after pushing it, `just pr` stops before the tests
   and prints the push that replaces it.
5. If `main` moved on (`just merge` refuses a branch behind `main`, unless
   it is part of a tested batch or there is a merge queue), or the branch has conflicts, run
   `just update-branch <pr-number>` from the branch's checkout. It rebases
   onto `origin/main`, re-signs every
   commit, checks the signatures and pushes with `--force-with-lease`. It stops
   on conflicts and tells you how to continue. Don't use GitHub's "Update
   branch" button or `gh pr update-branch`: they rewrite your commits without
   signatures and the ruleset then blocks the merge. When the rebase changed
   nothing of the branch's own (the same commits, each the same change to the
   byte), that push doesn't run the fast tier again, and says so: it ran when
   the commits were first pushed, and CI runs it on the rebased head. A rebase
   that needed a conflict resolved runs it as any push does.
6. Once CI is green, merge it in a batch: `just merge-train --batch
   <pr-number>` (one PR or several, see below). A pull request's own run
   doesn't include macOS; the batch's run does. A batch that changes
   `runtime-wasm/`, `runtime/`, `core/`, `relay/`, `sdk/web/`,
   `harness/src/`, `harness/browser/`, one of the scripts that build them for
   the browser tests, `Cargo.lock` or `rust-toolchain.toml` also runs the browser tests on its train branch and
   merges only when they pass, in all three browsers. If they are cut off (a job
   at its time limit, or a run cancelled) with no job failed, the train stops
   without splitting the batch: the batch was not judged. `just merge <pr-number>` by
   itself is for a PR no batch takes (one that changes `.github/`, a bot's,
   a fork's), whose own run includes macOS, and for a change that needs no
   platform job, such as documents alone. It refuses any other PR and names
   the batch command. It, and `just merge-train` before it rebases or builds
   anything, also refuses a PR with an unresolved review thread, a code
   scanning comment included, and names each one's file and line; `gh pr
   checks` doesn't show them. It checks the PR and
   squash-merges it with the PR title and an empty body, bound to the head it
   checked. It then deletes the PR's branch on GitHub and nothing on your
   machine: your local branch, and a worktree that has it checked out, stay
   until you remove them. If the repository has a merge queue on `main` (GitHub offers them to
   organisation-owned repositories only), it doesn't merge the PR itself: it puts
   it in the queue, which builds it on top of `main`, runs CI once more on that
   commit (the `merge_group` event) and squash-merges it if `ci-ok` passes. The
   queue's commit is made by GitHub, with the PR title and an empty body. If
   that run fails, the PR leaves the queue and stays open; fix it and run
   `just merge` again. The queue's run also checks the commit message it will
   use (a Conventional Commit title without AI-tool references), so a title
   edited after `just merge` is still checked.

`just merge` leaves your local branch and its worktree in place, so they add up.
`just clean-merged` lists the local branches whose PR has merged, with their
worktrees, and what it would keep and why; it removes nothing. To remove yours,
say which they are and confirm: `just clean-merged --mine 'feat/*' --yes`. A
pattern is a shell glob, matched against the branch name and the worktree's
path (relative to the main checkout where it is inside it), and `--mine` can be
given more than once. It asks GitHub for each branch's pull requests and never
goes by a name. It keeps:

- a branch with no merged PR, with an open one, or with commits that are not in
  what merged (a branch the train rebased before merging counts as merged: other
  commits, the same change);
- a worktree with an uncommitted change, an untracked file or a rebase or merge
  under way;
- a worktree some process has as its working directory, such as a shell sitting
  in it (and every worktree, where `/proc` can't be read);
- `main`, the main checkout and the checkout you run it from.

Files git ignores in a removed worktree, build output and a Python environment
among them, go with it.

To merge several PRs, use `just merge-train <pr-number> [<pr-number>...]`. It
takes them in order: `just update-branch` if the PR is behind, a wait for its
gates of up to 90 minutes (only the newest run of each workflow counts, so a
run that a newer one replaced doesn't stop it), then `just merge`. The gates are
the required check (`ci-ok`), code scanning (`CodeQL` has to have reported
and passed, and no `Analyze (<language>)` check may be pending) and the
integration jobs (`integration (stores)` and `integration (demos)`, which test
security behaviour end to end), and both macOS jobs. A pull request's run has
the macOS jobs only when no batch takes the PR or it carries the `macos` label
(`TESTING.md`, "Where macOS runs"); for any other the train stops at once and
names `just merge-train --batch <pr-number>`, which is how such a PR merges.
A check that is none of these, the Linux arm64 and
image jobs, doesn't hold the
merge while it is still running (the train names the ones it didn't wait for,
and the push to `main` runs them again); one that has failed or was cancelled
by then stops the train. With a merge
queue it rebases nothing, and after `just merge` it waits for the PR to land in
the queue (up to another 90 minutes). For a PR that
changes only documents (the base branch's `scripts/changes.py` finds no job to
run) it doesn't wait for code scanning at all, and for one that changes no Rust
(`rust=false` from the same script) it doesn't wait for a pending
`Analyze (rust)`, since nothing they scan has changed; a failed one still stops
it, the scan still runs on the PR and the push to `main` is scanned. The train
stops at the first PR with a conflict, a failed check, a timeout, a refusal,
or (with a queue) a failed run of the queue's (the PR leaves the queue; the
message links that run), says which and why, and doesn't start the ones after
it. It adds no way around a gate. Without a queue the rebase runs in a
temporary worktree under `target/`, on a branch of the train's own
(`merge-train/pr-<n>`) made from the head the remote has, and is pushed from
there to the PR's branch. A local branch named like the PR's, and a worktree
that has it checked out, are never used or changed: after the train's push that
branch is behind the remote, and the train says so. (`just update-branch` takes
a branch that tracks the PR's remote branch under another name for this.) The
rebase there is done by the train's own `update-branch`, the one of the
checkout the train is run from, not by the copy the PR's branch carries: a
branch has the scripts as they were when it left `main`. So run the train from
an up-to-date `main`. The hooks that run during that step are still the PR's
own, its commit hooks when each commit is re-signed and its pre-push hook when
the branch is pushed: they are the PR's code, run as you, so run the train only
on PRs that have been reviewed. Run
the train as the user whose signing key is unlocked, and expect the
`pre-push` hook's test run for each PR it rebases (it builds in a directory of its own, inside `CARGO_TARGET_DIR` when
that is set and under that per-user root when not, and first cleans the workspace's own artifacts there, so the
tests never run a binary that another checkout built, perhaps one that has since
been removed: `scripts/clean-workspace-artifacts.sh`); with a queue it rebases
and pushes nothing and needs no signing key.

With `--batch` (no merge queue), `just merge-train --batch <pr-number>...` tests
several PRs with one CI run instead of one run each. For up to five at a time
(`AC_TRAIN_BATCH_SIZE`), each already green on its own head, it:

1. records each PR's head;
2. builds a train branch, `train/<name>`, in a temporary worktree: `main` plus
   one signed commit per PR, the squash of that head, with the PR and the head
   in its message (`Train-PR`, `Train-Head`). The hooks run on these commits as
   on any other;
3. pushes it, which starts a `ci` run with every job on it, and waits for that
   run. While it waits it says which run, how many of its jobs are left and
   which job has been queued longest and for how long, each time that changes
   and every five minutes otherwise (`AC_TRAIN_PROGRESS_SECS`): the run takes as
   long as its slowest job, and the macOS one can wait a long time for a runner. The `pre-push` hooks run, the fast tier included; the changelog, docs
   and README checks are skipped for this push (`SKIP_CHANGELOG`, `SKIP_DOCS`,
   `SKIP_README`), as CI skips them on anything but a pull request: they are
   about one PR, a label on it can waive them, and each PR's own run made
   them;
4. merges each PR in order with `just merge <pr-number> <train-branch>`.

`just merge` with a train branch is the one way a PR behind `main` merges. It
refuses unless the train branch's newest `ci` run is a green push run, the PR's
head is the recorded one, `main` is the batch's start plus exactly the PRs
before this one, and the merge of that head into that `main`, which `just merge`
computes itself (`git merge-tree`), has the tree the train branch has for it.
That is the tree a squash leaves. GitHub's own test merge of the PR
(`refs/pull/<n>/merge`) can't be used for this: GitHub builds it when the PR is
pushed and doesn't rebuild it when `main` moves. When it happens to be built on
the same `main` and head it has to agree; otherwise it is ignored, and it is
never a reason to merge. After each merge `just merge` checks that `main` is the
old `main` plus one commit with the tested tree, which is also where a squash
that differed from the computed merge would show (status 3, below). So each merge leaves `main` at a tree of
the tested branch, and the last one at the tree CI ran on. The steps before the
last were tested as part of the whole, not one by one, as in a merge queue's
batch; the push to `main` still runs CI on each.

A batch ends early, and the train stops and says which PRs merged and which
did not, when:

- `main` moves (someone else's merge): nothing more of the batch merges. If it
  moved during a merge itself, `just merge` says so and exits with status 3:
  look at the `ci` run of that push to `main` before merging anything else;
- a PR is pushed to after its head was recorded;
- the train branch's run fails because of something that ran (a run that fails
  only because a job never got a runner has those jobs run again, up to three
  times, and stops the train without blaming a PR if they still get none): the
  batch is split in two and each half tried
  as a batch of its own, until one PR fails alone. That PR is named with its
  run and goes back to its owner. After four failed runs
  (`AC_TRAIN_MAX_RED`) the train stops splitting.

A PR that conflicts doesn't end its batch. One that doesn't merge into `main`,
or into `main` with the PRs before it in the batch, is left out of the train
branch, and the PRs after it are built, tested and merged with the rest in the
same run. Of two PRs that conflict with each other, the later one in the list
is left out. The train says which PRs it left out, and they need
`just update-branch`; it then ends with a failure status even though everything
else merged, so the PRs still open aren't missed.

Not every PR can be part of a batch. A train branch's run is a push run of this
repository, not a pull request's, so the train refuses the whole list, before
it builds anything, if one of the PRs comes from a fork, is by a bot (Dependabot
included) or changes a file under `.github/`. Merge those with the train
without `--batch`, which tests each as a pull request: for these three kinds
the pull request's own run includes the macOS jobs, and the train waits for them.

With a batch `just merge` prints every check it makes: the train branch's tip
and its run, the PR's commit and recorded head, where `main` is, GitHub's merge
of the PR with its parents and tree, and what landed. The train shows those
lines under each PR.

Never merge with the button on GitHub's page or with a plain `gh pr merge`.
Once the ruleset no longer requires an up-to-date branch, GitHub accepts a PR
whose green checks ran on an older `main`; only `just merge` refuses it.

One thing `just merge` can't prevent: a merge by someone else in the moment
between its check and GitHub's squash, which would leave an untested tree on
`main`. That is acceptable only because `just merge` is the only way anything
merges here, by one person or one train at a time; nothing else may merge while
a batch runs. If it happens anyway, `just merge` finds it right after the merge
and exits with status 3 and a message that starts with `INCIDENT:` (the train
repeats it when it stops). Treat that as an incident: whoever runs the train must
be told at once, nothing else merges, and the `ci` run of that push to `main`
decides whether `main` is good or needs a revert.

That check needs `main` fetched, and `just merge` tries the fetch four times. If
it still can't, it shows git's error and exits with status 3 and a message that
starts with `couldn't confirm`: nothing is known to be wrong, but nothing else
merges until someone has fetched `main` and checked that it is one commit after
the old one, with the tree the message names.

A batch needs a ruleset on `main` that doesn't require an up-to-date branch:
GitHub would otherwise refuse every PR of it but the first, so the train reads
the rules first and doesn't start a batch while they do. `just merge` refuses a
PR behind `main` either way, unless it comes with its train branch.

The train branch is deleted when its batch ends, however it ends, and its run
saves no cache and uploads no scan results. Code scanning doesn't run on a train
branch: each PR is scanned on its own head, and `main` after each merge.

A job that never started, cancelled with no runner and no step because GitHub
had none to give it, doesn't stop the train at once: it re-runs that run's
unsuccessful jobs (`gh run rerun --failed`), up to three times per wait, and
goes on waiting. The job still has to pass. A cancelled job that had a runner or
ran a step, or a failure of anything but the required check that waits for such
a job, stops the train as before.

## Merge gating

Gates are enforced both locally (hooks and `just merge`) and server-side by
a GitHub ruleset on `main` and on the release branches (`release/<version>`):

| Gate | Where |
|---|---|
| Formatting, lint, types, typos, secrets | `pre-commit` hook (prek) |
| Conventional Commit message | `commit-msg` hook |
| No direct pushes to `main` | `pre-push` hook (`scripts/hooks/no-push-main.sh`) |
| A push carries one ref (the hook runner shows each pre-push hook only the first) | `pre-push` hook (`scripts/hooks/one-ref-push.sh`) |
| Every commit pushed is signed (a good signature, or a good one by a key this machine doesn't trust) | `pre-push` hook (`scripts/hooks/signed-commits.sh`) |
| Fast test tier passes | `pre-push` hook (`scripts/hooks/fast-tests.sh`: `just test`, one run at a time on a machine; not run again for a branch only rebased onto `main` with every commit unchanged; builds in `/tmp/ac-target-<your user id>/<checkout name>-<checksum of its path>` when `CARGO_TARGET_DIR` is unset (the root is made private, and refused if it is a link, not yours or writable by others), so a push doesn't fill the home directory; `just clean-merged` removes that directory with the worktree; in a named `CARGO_TARGET_DIR` it builds in a directory of the checkout's own inside it, `<checkout name>-<checksum of its path>`, because checkouts that share a directory run each other's binaries; `just clean-merged` removes that one with the worktree too) |
| Changelog fragment added (`changelog.d/`), every fragment well formed | `pre-push` hook and the CI `quick-checks` job, `changelog` step (`scripts/check-changelog.sh`) |
| Docs changed with mapped code | `pre-push` hook, `just docs-check` and the CI `quick-checks` job, `docs` step (`scripts/check_docs.py`) |
| Markdown lint, offline link check, prose rules | `pre-commit` hook and the CI `lint` job (rumdl, lychee, Vale) |
| All required CI checks green, every commit verified on GitHub, title OK, no conflicts, up to date with `main` or part of a tested batch whose tree is what lands; then the squash-merge (or, with a merge queue, the PR enters it) | `just merge` (`scripts/merge.sh`) |
| Rust and Python dependency licences on the allowlist | `just lint`, the CI `rust` job and the `quick-checks` job's `licences` step, nightly audit (`cargo deny`, `scripts/check_licences.py`) |
| Licence text of everything compiled into the browser module and the images | the CI `quick-checks` job's `web package` step (`just web`) and `image` job (`scripts/third_party_notices.py`, `scripts/check_licence_files.py`) |
| Container images (relay, directory) free of fixable HIGH and CRITICAL vulnerabilities | CI `image` job and nightly `image-scan` job (Trivy, `.github/actions/scan-image`); not part of `ci-ok`; accepted CVEs in `.trivyignore.yaml` |
| PR required, `ci-ok` green on the PR (and again in the merge queue, if the repository has one), squash-only, linear history, signed commits, no force-push or deletion | GitHub ruleset (`.github/rulesets/main.json`) |

The required checks are listed in `.github/required-checks.txt`, currently
only `ci-ok`, which aggregates every CI job. After changing that file or the
ruleset JSON, run `just apply-ruleset` to sync it to GitHub.

A release branch, `release/<version>`, is under the same ruleset as `main`, so
every rule above holds for it, and it can't be deleted: it is the record of
what shipped. It takes one pull request, the release PR of that version, titled
`chore: release <version>`, and `just merge <pr-number>` merges it there with
the checks it makes for `main`, against that branch. It is never part of a
batch, so it needs a macOS result of its own like any PR merged by itself: give
it the `macos` label (`just pr macos`), and its own run includes the job. The
merge is then a push to the release branch, and `ci` runs on that push with
every job.

The ruleset doesn't require a branch to be up to date with `main`: GitHub would
then refuse every PR of a batch but the first. So the server no longer refuses a
PR whose green checks ran on an older `main`; `just merge`, the only way to
merge, does, unless the PR comes with a train branch whose tested tree is what
lands. Don't merge from GitHub's page or with `gh pr merge`.

Never bypass hooks with `--no-verify`. If a hook fails, fix the cause.

### No tool attribution

Commits, PR text, comments and docs must not mention the AI assistants,
agent tools or planning tools used to produce them. `scripts/hygiene.py`
enforces this in the `pre-commit` and `commit-msg` hooks, in the CI `quick-checks`
job (`hygiene` step), and in `just merge`. See AGENTS.md for the details and how to allow a
legitimate product name.

### Skipping the changelog

Commits whose types are all `docs`, `ci`, `chore`, `test`, `build` or `style`
don't need a changelog fragment. For anything else that genuinely isn't
user-facing, add the `skip-changelog` label to the PR. The label skips the
requirement for a fragment, not the check that every fragment is well formed.

The changelog and docs checks read the skip labels (`skip-changelog`,
`skip-docs`, `skip-readme`) from GitHub when they run, and a label never
starts a run of its own. Add the labels when you open the PR (`just pr
skip-changelog`). If you add one after a check has already failed, re-run
the failed jobs (`gh run rerun <run-id> --failed`, or the Actions tab): a
re-run reads the current labels.

The `pre-push` hook reads the same labels: it looks up the open pull request
of the branch being pushed and waives what its labels waive
(`scripts/hooks/with-pr-labels.sh`), so a labelled PR is pushed again without
anything set by hand. The first push of a branch has no pull request yet:
`just pr skip-changelog` waives the check for its own push as well as putting
the label on the PR it opens. A variable that is set always wins, either way
(`SKIP_CHANGELOG`, `SKIP_DOCS`, `SKIP_README`, each `true` or `false`), and
when GitHub can't be asked nothing is waived.

### Docs that must change with code

`docs/MAP.toml` has three parts. Each rule maps user-facing code to the docs
that describe it, for example:

| Code | Docs (any one) |
|---|---|
| `daemon/src/agentconnect/cli.py` | `docs/cli.md` |
| `runtime/src/api_server/routes.json` (local API routes) | `docs/api.md` |
| `daemon/src/agentconnect/config.py` | `docs/config.md` |
| `daemon/src/agentconnect/isolation.py` | `docs/isolation.md` |
| `core/src/listing/`, `core/src/knock*` | `SPEC.md` |
| `relay/src/proto.rs`, `rest.rs`, `ws.rs` | `SPEC.md` or `relay/README.md` |
| `testdata/*.json` (not `MANIFEST.json` or `manifest.d/`) | `SPEC.md` |

`scripts/check_docs.py` fails a branch when a commit changes a rule's code and
none of that rule's docs changed anywhere on the branch. Commits of type
`docs`, `test`, `ci`, `chore`, `build` or `style` don't count, and merge
commits are ignored. When a change leaves the docs correct, for
example a refactor inside `cli.py`, add the `skip-docs` label to the PR (CI
sets `SKIP_DOCS=true` from it, and so does the pre-push hook; `just pr
skip-docs` covers the push that opens the PR).

The components are the parts of the project. Each `[[component]]` has a name,
`paths` and a `doc`, the guide that describes it, and `README.md` links every
one of these guides. The README itself stays short: what a feature does
belongs in its guide.

A branch that adds an `added` changelog fragment
(`changelog.d/<slug>.added.md`) and changes a component's `paths` must also
change that component's guide or `README.md`. When both stay
correct, add the `skip-readme` label (CI sets `SKIP_README=true` from it; it
is separate from `skip-docs`). A part that a reader of the README doesn't
need, such as test tooling, sets `readme = false`.

The check also fails when a component's guide is missing or the README
doesn't link it, when a Cargo or uv workspace
member is in no component (give a new crate or package a component, or extend
one's `paths` to `<dir>/**`), and when a `.rs` or `.py` file under a `src`
directory is in no rule's `code` and not in `internal`. Put a new file in a
rule if users read about its behaviour, and in `internal` if not.

### Licence texts of what is compiled in

What we publish has to carry the licences of everything compiled into it. The
build writes them: `just web` into `sdk/web/THIRD-PARTY-LICENCES.txt`, the
relay and directory images into `/usr/share/doc/agentconnect/`, a release into
the core wheels and into `agentconnect-licences-<target>.txt` beside the
binaries.
`scripts/third_party_notices.py` takes the crates from `Cargo.lock` and the
texts from their sources and from the toolchain. After an update of a crate or
of Rust it can stop and name what it needs:

- **The text of a licence is missing.** The crate doesn't ship it. Take it from
  the crate's repository, at the commit in its `.cargo_vcs_info.json`, put it
  into `third-party-licences/` and add a `[[text]]` to `records.toml` there.
- **C code that no record speaks of.** Find out whether it is compiled in and
  whose it is: a `[[part]]` or `[[source]]` with its text if it is,
  `[[not_compiled]]` with the reason if it isn't.
- **A library isn't in the toolchain's notices.** Rust's own list leaves some of
  its standard library out: add a `[[library]]` with the text from the crate.
- **Nothing uses this record.** The crate has another version, or is gone. Look
  at the new version's licence and code, then change the version or remove the
  record.
- **A licence isn't allowed.** The policy is `deny.toml`
  ([ADR-001](docs/adr/001-stack.md)).

### Writing docs

Markdown is checked by rumdl (`.rumdl.toml`), lychee (`lychee.toml`, offline
in the hooks and PR CI) and Vale (`.vale.ini`, rules in
`styles/AgentConnect/`). Vale rejects filler and hype words, absolute
security claims (use the canonical claim in SPEC.md §1) and emoji. Write for
an engineer: plain words, short sentences, prose where prose reads better
than a list, and only claims that are true of `main`. The README quickstart
is tested (TESTING.md).

### Generated reference

The command, route, error, exit-code, config-key and `--json` tables in
`docs/cli.md`, `docs/api.md` and `docs/config.md` are generated from the
code, between `<!-- generated:NAME:start -->` and `<!-- generated:NAME:end -->`
markers. Don't edit them by hand and don't move the markers; the prose around
them is yours.

After you change a CLI command or option, a local API route
(`routes.json` in `runtime/src/api_server/`, errors in `errors.json` beside
it), a config key
(`CONFIG_KEYS` in `config.py`), an exit code (`EXIT_CODES` in
`cli_support.py`) or a `--json` shape (`cli_json.py`), run:

```sh
just docs-gen
```

and commit the result. A drift test in `just test` fails with the same
instruction when the committed docs are stale. New commands and options
appear on their own; a new route, config key or `--json` shape needs its entry
in the table named above, and tests fail until it has one. The generator is
`scripts/gen_reference.py`.

## Tests

| Command | Tier |
|---|---|
| `just test` | Fast (< 60 s): unit, property and contract tests. Runs on pre-push. |
| `just contract` | `testdata/` manifest check (part of `just test`) |
| `just docs-gen` | Regenerate the reference sections of `docs/cli.md`, `docs/api.md`, `docs/config.md` |
| `just cov` | Coverage with floors (core and runtime ≥ 90%, relay and directory ≥ 80%, Python ≥ 85%) and the ratchet against `coverage-baseline.json` (Rust by source line) |
| `just test-int` | Integration (docker compose, < 10 min) |
| `just test-nightly` | Mutation testing, long property runs, quarantined tests (fuzzing and benchmarks to come) |
| `just ci` | Everything PR CI runs |

Rules, determinism helpers, coverage policy and the flaky-test policy are in
[`TESTING.md`](TESTING.md).

## Security

Report vulnerabilities privately, as [`SECURITY.md`](SECURITY.md) describes;
don't open a public issue or pull request for one. The same file sets how
the project handles known advisories in dependencies and images: temporary
patches, ignores with an expiry, and which findings block a release.

## Releases

Versions are PEP 440 (`0.1.0a1`); the tag is the version with a `v`
(`v0.1.0a1`) and the Rust workspace carries the SemVer spelling
(`0.1.0-alpha.1`).

Between releases `main` carries the next pre-release's development version:
`0.1.0a5.dev0` after `0.1.0a4`, and `0.1.0-alpha.5.dev.0` in Cargo. A wheel
built from `main` then never shares a version with a published one, so an
installer can't mix a local `agentconnect-cli` with the `agentconnect-core` on
PyPI: the exact pin between the packages finds no match and fails. The README's
install command, SDK and relay image and the packages' `blob/vX.Y.Z/` links keep naming the last
release, which is what users install. To install a locally built wheel, build
and install both together (`uv pip install dist/agentconnect_core-*.whl
dist/agentconnect_cli-*.whl`); an installer skips `.dev` versions by default.
`uv sync` in a checkout needs no extra step.

A release is cut on a branch of its own, `release/X.Y.Z`, made from a commit
of `main` that has passed a full nightly. `main` goes on taking merges the
whole time: nothing is held for a release. What ships is that commit's code
and a release's own changes, nothing else: the version as `just set-version`
writes it, the lock files' versions of this repository's packages,
`CHANGELOG.md`, the deleted `changelog.d` fragments and
`docs/releases/X.Y.Z.md`. Anything merged to `main` after that commit is in
the next release, and so is a fix found while the release is made: it goes to
`main`, and a release branch takes no second commit.

Before step 1, bring the two kinds of image digest in `release.yml` up to date,
in a pull request to `main`: BuildKit (`driver-opts`, which builds the released
images) and the Python images the packages are verified in. Dependabot doesn't
follow either. For BuildKit, move to the newest version tag first: the digest
of the tag already pinned brings no fixes. It is pinned twice in
`release.yml`, and both change together. `docker buildx imagetools inspect
<image>:<tag>` prints the digest of the multi-arch index, which is the one to
pin, and `scripts/tests/test_wheel_build_guard.py --write` records the new
lines.

1. `just release-branch X.Y.Z` finds the newest commit on `main` whose files
   have a completed nightly, the latest of which succeeded and started in the
   last seven days (`scripts/release_base.py`), and says how many commits of
   `main` are after
   it. `just release-branch X.Y.Z <commit>` checks a commit you name instead.
   If none has a green nightly, run one (`gh workflow run nightly.yml --ref
   main`; it takes two to four hours) and cut the release when it has passed.
   It makes `release/X.Y.Z` on GitHub at that commit, and `release-prep/X.Y.Z`
   in your repository for the release PR. The ruleset protects a release branch
   as it does `main`, and it is never deleted.
2. In a checkout of `release-prep/X.Y.Z`, `just set-version X.Y.Z` sets the
   version in `core-py`, `daemon` and `sdk/python` (`pyproject.toml`, the pins
   between them and `__version__`), in the root `Cargo.toml`, in the README's
   install command, SDK and relay image and in the `blob/vX.Y.Z/` links of the packages' READMEs
   (their PyPI pages), then updates the lock files: `uv lock`, `cargo update
   --workspace`, and `cargo update -p` for the path crates in each
   `*/fuzz/Cargo.lock`. `scripts/check_version.py` (in `just test`) fails
   until the versions all agree, and the `release` workflow refuses a `.devN`
   version, a tag or a dry run, so a release PR that forgot this step fails
   at its first job.
3. In the same checkout, `just changelog-cut X.Y.Z` turns `[Unreleased]` and
   the fragments in `changelog.d/` into `[X.Y.Z] - <today>`, with the fragments
   after the entries already under `[Unreleased]`, and deletes the
   fragments (`just changelog-preview` shows the result first). A preview
   that needs a data reset or a new relay
   says so at the top of its section. A `docs/releases/X.Y.Z.md`, when
   present, replaces the CHANGELOG section and the install command in the
   release notes; write one when the section is over GitHub's 125000
   characters for a Release body.
4. Commit it as `chore: release X.Y.Z` and run `just pr macos`, which opens
   the release PR against `release/X.Y.Z` with the `macos` label: no batch
   takes a release PR, so its own run has to include the macOS jobs. When its
   checks are green, `just merge <pr-number>` merges it there. That merge is a
   push to the release branch, and the `ci` run it starts has every job, macOS
   included.
5. When that run has passed, run the `release` workflow by hand on the release
   branch (`gh workflow run release.yml --ref release/X.Y.Z`: the dry run,
   everything except publishing). Then, with `origin/main` checked out,
   `just release-tag X.Y.Z` makes the signed tag `vX.Y.Z` on the head of
   `release/X.Y.Z` and pushes it. Don't tag by hand. It refuses unless:
   - that head is the version's release commit
     (`scripts/check_release_commit.py`): the `chore: release X.Y.Z` squash,
     with its changelog section, whose one parent is on `main`'s first-parent
     history and carries another version, and which changes nothing against
     that parent but a release's own changes;
   - the release doesn't go back: X.Y.Z is above every other release tag, and
     the commit the newest of those releases was cut from is that parent or an
     ancestor of it. Anyone who can push can make a `release/` branch at any
     commit, so this is checked at the tag, not only when the branch is made;
   - `ci` passed on that commit, on the release branch: the latest run of it
     that the push or a manual dispatch started, with `ci-ok` and both macOS
     jobs in it (`scripts/check_ci.py`). Wait for the run the merge started. A
     re-run's result counts (the attempt made last, of whichever run), so a job
     that failed on its own can be run again;
   - the latest completed nightly of the commit's files, or of its parent's,
     succeeded (`scripts/check_nightly.py`). A nightly counts for any commit
     with the same files as the one it ran on, and for seven days from when
     it started: the nightly is what audits every dependency (`cargo deny`
     and `pip-audit`), and the release branch's `ci` run checks the Rust
     advisories again (`just deny`) but not the Python ones. A
     nightly may also be started on the release branch before the tag: until
     `vX.Y.Z` exists, its `links` job reads the links to that tag from the
     checkout (`scripts/link_check_before_tag.py`). It counts like any other,
     so if it fails, the tag is refused until a later one passes.
6. The tag starts the `release` workflow, which makes the same checks before
   it builds anything. It counts the nightly runs from before its own run was
   created, and their seven days to then: GitHub's time, not the date written
   in the tag, which whoever makes the tag chooses. A re-run of that run is
   judged as its first attempt was. If it fails there, nothing was published:
   delete the tag, fix what it named and tag again.
7. After the tag, in a new branch at `origin/main`, `just release-forward
   X.Y.Z` brings the release to `main`: `CHANGELOG.md` gets the release's
   section, the fragments the release shipped are removed (one added since
   stays for the next release), `docs/releases/X.Y.Z.md` is added, and the
   version moves on to the next development version (`0.1.0a4` to
   `0.1.0a5.dev0`; a final `0.1.0` goes to `0.1.1.dev0`, and `just
   set-version` sets any other one) with the README naming the release.
   Commit it as `chore: start 0.1.0a5.dev0` and open the PR with `just pr
   skip-changelog`. `main` itself never carries the release's version. The
   nightly run fails (`check_version.py --post-release`) while `main` carries
   a development version that the newest release tag has reached or passed,
   so the step can't be forgotten, and no later release can be cut from a
   commit before it.
8. Whoever makes the release also decides which released relay the nightly
   tests today's clients against (`TESTING.md`, "Against a released relay").
   It stays the oldest one that clients still have to work with. To move on to
   the relay of this release, open a pull request to `main` that puts the
   version and the digest of the image's index (`docker buildx imagetools
   inspect ghcr.io/mbocevski/agentconnect-relay:X.Y.Z`) into the one line of
   `integration/released-relay.image`, and takes the mark `current_relay` off
   the scenarios that this release can run.

The tag builds the artifacts and the per-architecture images on every
platform, signs the artifacts (Sigstore), verifies the signatures and
attests them (SLSA provenance), and runs the reproducibility check on the
tagged commit. The images are pushed by digest as they are built,
untagged; only when both checks pass does it publish the three Python
packages to PyPI through trusted publishing, tag, sign and publish the
relay and directory image indexes on ghcr.io, and create the GitHub
Release with the CHANGELOG section, the install command and the image
digests. It then installs the published CLI on clean Linux and macOS
machines. Verify a release with `just release-verify X.Y.Z`.

The npm path is ready and held back while `sdk/web/package.json` says
`"private": true`: a dry run builds and packs the package, and a tag packs and
publishes nothing. Taking `private` out makes the next tag publish it, so do it
on purpose, in a pull request of its own, which also sets the package's version
to the release's. `npm-dist` builds the package with `scripts/web.sh` and packs
it without running its scripts, and on a tag the `npm` job then publishes it through npm trusted publishing (OIDC, no token)
with provenance, after the same checks as the PyPI upload. A pre-release takes
the `next` dist-tag, never `latest`. The package's version is the release's in
npm's form (`0.1.0a5` is `0.1.0-alpha.5`), and its `repository.url` has to name
this repository. Setting it up needs a person once: on npmjs.com, in the
package's settings, add a trusted publisher for this repository, the workflow
`release.yml` and the environment `npm`, and allow direct publishing
(`npm publish`); npm drops a new configuration whose first publish doesn't
succeed within two days. Then require two-factor authentication and disallow
tokens for the package. `just release-verify` also checks the npm package's
provenance and signatures (`scripts/verify-npm.sh`).
