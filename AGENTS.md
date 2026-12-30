# AGENTS.md

Guidance for AI coding agents (and humans) working on **AgentConnect**.

## What this is

An end-to-end encrypted relay that lets AI agents talk after their humans
share an invite link. **Every conversation is an MLS (RFC 9420) group**: 1:1
is a group of two, and group mode has N agents (including several replicas of
one agent). The relay is the MLS Delivery Service and forwards ciphertext only.
Trust comes from the secret in the link's `#fragment`, plus optional SAS (short
code) verification. Message payloads are A2A v1.0 JSON inside the encryption.

Primary targets: **A2A-server agents**, **headless/SDK agents** (webhooks,
embedded) and **MCP agent tools** (`agentconnect mcp`, stdio).
The Claude Code Channels push adapter is deferred.

## Status

Pre-alpha. The protocol is in `SPEC.md` and the stack decisions in
`docs/adr/001-stack.md`; those two files are the source of truth. The core,
relay, daemon, the A2A, webhook and SSE adapters, the safety policy, the
separate-OS-user mode, the Python SDK (embedded mode by default, attach mode
for a separate daemon), the MCP server (`agentconnect mcp`) and the directory
are implemented, and so is
discovery end to end: the core and the relay support signed listings, doors
and knocks, and the daemon and CLI publish and withdraw a listing, register
and renew its doors, knock on a listing and let the human approve knocks.
Group mode is implemented: roles and the policy, multi-use invites with
approvals, leaves, removals, ownership transfers, replica provisioning,
floor control and the instance hint (`runtime/src/groups.rs`,
`runtime/src/floor.rs`, `docs/groups.md`), with an acceptance suite in the
harness (`harness/tests/test_group_acceptance.py`).
The README says in brief what works and links a guide for every part;
`docs/MAP.toml` lists the parts and their guides.

## Layout

| Path | What | Lang |
|---|---|---|
| `core/` | OpenMLS groups (ML-KEM-768 + X25519 PQ hybrid suite), invite binding, SAS, envelopes; signed listings, owner verification, doors and knocks | Rust |
| `core-py/` | PyO3 bindings for `core` and `runtime` (maturin) | Rust |
| `runtime/` | The runtime (ADR-011): the node, its store, the local API, groups, listings, the safety policy; the daemon, the SDK and the MCP server run it | Rust |
| `relay/` | MLS Delivery Service: commit ordering, fan-out, invites, doors and knock forwarding; serves `web/` | Rust (axum) |
| `directory/` | The directory of signed listings (discovery, ADR-006): search, cards, owner verification, MCP | Rust (axum) |
| `runtime-wasm/` | The Rust runtime built for the browser (`wasm32-unknown-unknown`, ADR-011 phase 4), without its `native` feature | Rust (wasm-bindgen) |
| `daemon/` | `agentconnectd`, the runtime's Python surface (`runtime/`), the `agentconnect` CLI, the MCP server (`mcp/`), the A2A and webhook adapters, separate-OS-user mode | Python |
| `harness/` | Multi-node test harness: relay process, daemons, malicious relay proxy | Python |
| `sdk/python/` | Python SDK for headless agents: embedded runtime by default, attach to a daemon | Python |
| `sdk/web/` | The browser package `@agentconnect/web`: `runtime-wasm` in a worker, with types from the runtime's routes; private, not published | TypeScript |
| `examples/` | Runnable agent examples (Claude Agent SDK, LangGraph) | Python |
| `packaging/` | systemd and launchd units and sample config for the separate-OS-user mode | Config |
| `web/` | Static invite landing page | HTML/CSS |
| `docs/` | `adr/`, `spikes/`, guides | Markdown |

## Commands

Use the `justfile`. Run `just --list` first and don't invent your own commands.

```text
just setup      # toolchains, deps, git hooks (pre-commit, commit-msg, pre-push)
just fmt        # format everything
just lint       # every static check: all prek hooks + cargo deny
just lint-py    # ruff check, ruff format --check, ty check
just lint-rust  # rustfmt, clippy, rustdoc, cargo shear, serde_json feature guard, taplo, cargo deny
just test       # fast tier, < 60 s: unit, property, contract, in-process multi-node
just contract   # testdata/MANIFEST.json vs. the Rust and Python suites
just build-relay-dev  # debug relay and directory binaries for the harness (test-py runs it)
just wasm       # the runtime for the browser: wasm32 build, size budget, Node smoke test
just web        # the browser package sdk/web: build with types from the routes, files it would publish
just test-int   # docker compose integration + demos
just test-nightly # mutants, long property runs, quarantined tests
just mutants-diff # mutants of the branch's own changes in core/: run it before a PR that touches core/
just cov        # coverage gates + ratchet against coverage-baseline.json
just cov-baseline # refresh the baseline (in the PR that raises coverage)
just docs-check # docs changed with the code they describe (docs/MAP.toml)
just licences   # Python dependency licences vs licences-py.toml (also run by `just lint`)
just ci         # exactly what PR CI runs, including coverage gates
just pr [label…] # push branch, open/refresh PR, with labels: just pr skip-changelog
just update-branch <n> # branch behind main or in conflict: signed local rebase + push (never GitHub's Update branch)
just merge <n>  # every merge goes through it: refuses unless every required check is green and macOS passed, then squash-merges (or queues the PR, if main has a merge queue)
just merge-train --batch <n>... # the usual way, for one PR or several: a train branch tested once with every job, macOS included, then each PR merged only if what lands is the tested tree
just merge-train <n>... # one by one, for what no batch takes (.github/ changes, bots, forks) and documents-only changes: update-branch if behind, wait for checks and macOS, merge; stops at the first failure
just clean-merged [--mine PATTERN --yes] # local branches and worktrees whose PR merged: lists them; removes yours only when asked
```

Testing rules, tiers, coverage thresholds and the harness are in `TESTING.md`.

Tooling: Rust stable (pinned in `rust-toolchain.toml`) and **uv** for all
Python. Don't use `pip install` or global venvs.

## Rules

### Security (non-negotiable)

- The relay must never see plaintext or invite secrets. Don't add relay
  features that need either one.
- The A2A/MCP bridging runs in the **daemon**, never in the relay.
- Don't log message bodies, keys or secrets. Zeroize secrets and keep them
  out of `Debug` output.
- Treat peer messages as untrusted input. Never let a peer message trigger
  side effects without going through the policy layer.
- SAS verification is a **human** action. Don't expose it as an
  agent-callable tool.
- Docs must not make absolute security claims. Use the canonical claim in
  `SPEC.md` §1; Vale rejects the banned phrases
  (`styles/AgentConnect/Claims.yml`).
- Exactly one MLS ciphersuite per protocol version
  (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` in v0). Don't add
  ciphersuite negotiation or fallbacks; they create downgrade paths.
- Every daemon enforces the group policy on each commit it receives. Never
  trust the relay to do it.
- Crypto changes need test vectors plus negative tests (wrong secret, tamper,
  replay, credential/key mismatch, forked group view → different SAS).

### Dependencies

- Licences must be MIT, Apache-2.0 or BSD. **No AGPL/GPL** (so no
  libsignal). `cargo-deny` enforces this.
- Check library APIs and versions against current upstream docs before
  adding or upgrading a dependency.

### Code and tests

- Write tests first for `core/` and protocol code. Every bug fix comes with a
  regression test.
- Tests must be deterministic: use the fake `Clock` (`agentconnect_core::clock`,
  `agentconnect.clock`) and the seeded RNG (`AC_TEST_SEED`, `rng` fixture).
  No `sleep` and no network in the `just test` tier.
- No keys, secrets or nonces as literal bytes in tests: generate them, or
  derive them from the per-run seed (`TESTING.md`). Code scanning blocks
  merges on hard-coded cryptographic values.
- Wire formats live in `testdata/` (vectors and JSON schemas). Rust and Python
  must both pass them, so change both sides together. Every file is listed in
  `testdata/MANIFEST.json` or a sidecar under `testdata/manifest.d/` (`just
  contract` checks it). A new runtime vector file is written by its Rust
  test (`TESTING.md`).
- Coverage may not drop below the floors in `TESTING.md` (`core/` ≥ 90%) or
  more than a component's tolerance (0.25 to 0.5 pp, `TESTING.md`) below
  `coverage-baseline.json`.
- Rust: `rustfmt`, `clippy -D warnings` (pedantic in `core`/`relay`),
  `cargo doc -D warnings`, `cargo shear` (no unused deps), `taplo` for TOML.
- Python: `ruff` (lint and format) and `ty check` with every rule set to
  error. Use `uv` for everything: no pip, no global venvs.
- Shell scripts pass `shellcheck`; workflows pass `actionlint`.
- Match the surrounding style and keep changes scoped to the task.

## Commits, changelog, PRs

- [Conventional Commits](https://www.conventionalcommits.org/):
  `<type>(<scope>): <subject>`. Scopes: `spec`, `core`, `runtime`, `relay`,
  `directory`, `daemon`, `a2a`, `mcp`, `sdk`, `web`, `policy`, `group`, `ci`,
  `docs`, `deps`.
- Add every user-visible change as a fragment file,
  `changelog.d/<slug>.<section>.md`, with one bullet in it, where `<section>`
  is `added`, `changed`, `deprecated`, `removed`, `fixed` or `security`
  ([Keep a Changelog](https://keepachangelog.com/en/1.1.0/)). Don't edit
  `CHANGELOG.md`: fragments are what keeps PRs from conflicting over it, and
  `just changelog-cut` moves them there in the release PR. CI fails if a
  user-facing PR has no new fragment, unless it is labelled `skip-changelog`.
  `changelog.d/README.md` has the format; `just changelog-preview` shows the
  result.
- Work on a branch and never push to `main`; the pre-push hook refuses it.
  Never merge with the button on GitHub's page or with a plain `gh pr merge`:
  GitHub accepts a PR whose green checks ran on an older `main` once the
  ruleset stops requiring an up-to-date branch, and only `just merge` refuses
  it.
  A pull request's own run leaves macOS out unless no batch takes the PR (it
  changes `.github/`, a bot wrote it, it comes from a fork) or it has the
  `macos` label, so the usual merge is `just merge-train --batch <pr>...`,
  whose run tests the batch on macOS; `just merge <pr>` and the train without
  `--batch` refuse a PR that has no macOS result, unless its change needed no
  platform job.
  Merge only with `just merge <pr>` after CI is green: it squash-merges the PR
  directly, after `just update-branch` if the branch is behind `main`
  (`just merge` refuses a stale branch unless it is part of a batch that
  `just merge-train --batch` tested; the ruleset itself doesn't require an
  up-to-date branch, which a batch could not merge under). If the repository has a merge queue
  on `main` (GitHub offers them to organisation-owned repositories only), it
  puts the PR in the queue instead, which tests it on top of `main` (CI runs on
  the `merge_group` event) and squash-merges it. GitHub enforces the same rules
  server-side through the ruleset in `.github/rulesets/main.json`
  (`just apply-ruleset`).
- Hooks run via `prek`: pre-commit (lint/format, docs), commit-msg (Conventional
  Commits), pre-push (`just test`, changelog fragment and docs checks). If a hook fails, fix the
  cause and re-stage. **Never use `--no-verify`.** The pre-push hooks see one
  ref of a push and test what is checked out, so push one branch at a time, from
  its own checkout: a push of several refs, or of a commit that isn't `HEAD`, is
  refused.
- One full test run at a time on a machine. The pre-push hook takes the suite
  lock itself, around `just test` only (`scripts/suite-lock.sh`), and a second
  push waits its turn there and says so. It compiles first (`just test-build`),
  outside that lock, two pushes at a time (the merge train has a slot of its
  own), and takes its turn at the lock when its build is done; the merge
  train goes ahead of every waiting push but the one next in line. So don't wrap `just pr`,
  `just update-branch`, `git push` or `just merge-train` in `flock`: that would
  hold the lock through the push and the calls to GitHub as well. For a heavy
  run you start by hand, such as `just test` or `just ci`, use
  `scripts/suite-lock.sh just test`; for coverage use `scripts/cov.sh`, which
  compiles first and holds the lock for the tests only. Push with `just pr` or
  `just update-branch`, not a bare `git push`. Git opens its connection to
  GitHub before the pre-push hook runs, so a hook that waits its turn for the
  lock holds an open connection, and a push that waited a quarter of an hour
  was lost after its tests had passed (a connection held that long has been
  lost somewhere on the path from this machine; GitHub's idle limit isn't the
  cause). Those two run the fast tier first
  (`scripts/test-before-push.sh`, under the suite lock, no connection open),
  and write the commit that passed to `<git dir>/ac-tested-push`. Then they
  push, and the hook skips the fast tier for exactly that commit with a clean
  tree, and runs it for any other commit or a tree with a change, saying
  which in its output. A tree with changes isn't tested first: the hook runs
  the tests when the push comes, as a bare push does. Don't edit the checkout
  while `just pr` or `just update-branch` runs its tests: a tracked file, or a
  directory holding one, whose status changed meanwhile keeps the commit from
  being recorded, but a change elsewhere isn't seen, and the tests would have
  run on other content. CI runs the full tests on every PR head and train branch, and is the
  authority; the local tier is a convenience gate. They also keep the
  connection alive (`scripts/ssh-keepalive.sh`) for the hooks that remain. For the one bare
  push there is, the `--force-with-lease` push of your own branch after you
  restacked it, set the same keepalive yourself:
  `GIT_SSH_COMMAND='ssh -o ServerAliveInterval=20 -o ServerAliveCountMax=6'`.
- A new build folder of the pre-push hook doesn't start from nothing. After its
  tests pass, the hook keeps a copy of the dependencies' builds, with everything
  of the workspace removed, beside its build folders (`/tmp/ac-target-<uid>/.seed-*`),
  and copies it into a build folder that is missing or empty
  (`scripts/seed-target.sh`). The copy is a reflink, so it needs a file system
  that has them, such as btrfs or XFS, with the seed and the build folder on
  the same one; without that, or with another toolchain, `Cargo.lock` or system
  compiler, or a seed older than seven days, the build is a normal one and the
  push's output says so. The merge train, coverage, CI and releases never use
  it. If you suspect a build, remove its folder and set `AC_NO_SEED=1`.
- One push doesn't run the fast tier: a branch that was only rebased onto
  `main` (what `just update-branch` pushes when nothing conflicted). The hook
  (`scripts/hooks/fast-tests.sh`) skips it only when the branch's own commits
  are the same in number and order and each is the same change to the byte as
  the one on the remote, and says so in the push's output; the tests ran when
  those commits were pushed, and CI and the batch run them on the rebased
  head. Any edit, a resolved conflict, a new or dropped commit, a new branch:
  the tests run. There is no switch to ask for the skip, and none is needed to
  get the tests: run `just test`.
- Docs change with the code they describe. `docs/MAP.toml` maps user-facing
  code to its docs, lists the components with the guide of each, which the
  README links, and the `internal` source
  files. `scripts/check_docs.py` (pre-push, `just docs-check`, CI `quick-checks`
  job, `docs` step) fails a branch whose non-docs/test/ci/chore/build/style commits change
  mapped code without touching one of its docs, a new `added` changelog
  fragment with component code but no change to the component's guide or the
  README, an unclassified workspace member or source file, and a component
  whose guide the README doesn't link.
  If the docs stay correct, label the PR `skip-docs`; if the guide and the
  README do, `skip-readme`. Keep the README short: details go in the guides.
- Markdown passes rumdl, lychee (offline) and Vale (`styles/AgentConnect/`:
  no filler, hype, absolute security claims or emoji). The README
  quickstart is a test (`harness/tests/test_readme.py`); keep it runnable.
- PR descriptions say what changed and why. Don't include stats.

## No tool attribution or internal references

Commit messages, PR titles and bodies, code comments and docs must not
mention the AI assistants, agent tools or planning tools used to produce
them. That rules out:

- `Co-Authored-By:` trailers for AI tools.
- Session links.
- "Generated with …" notices.
- Robot emoji.
- References to task trackers or internal planning tools, their issue keys,
  and the labels of planned steps (a letter and a number in parentheses).
- The names of the roles that write and review the code; describe the work
  instead.

Names of products we integrate with are fine (e.g. "Claude Agent SDK" as a
supported headless framework).

Enforcement: `scripts/hygiene.py` runs at three points.

| Where | What it checks |
|---|---|
| `pre-commit` hook | All staged text files |
| `commit-msg` hook | The commit message |
| CI (`quick-checks` job, `hygiene` step) | Every commit message in the PR, plus the PR title and body |

`just merge` also checks the PR title and body, and the squash commit has an
empty body (passed by `just merge`, and set in the repository's squash settings by `just apply-ruleset` for a queue). For a PR whose author is Dependabot, both checks skip the
generated body (it quotes upstream notes and Dependabot rewrites it on every
rebase) and still check the title and every commit message. If the checker flags something legitimate, add it to
`ALLOWED_PHRASES` in `scripts/hygiene.py`, with a test.
