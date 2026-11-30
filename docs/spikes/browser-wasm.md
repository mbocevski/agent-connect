# Spike: the core and encrypted storage as WebAssembly in a browser

- **Date:** 2026-11-30
- **Code:** branch `spike/browser-wasm` (commit `ec438dd`), directory
  `spikes/browser-wasm/`. Throwaway: not a workspace member and not merged. Its `README.md` says
  how to rerun every number below.
- **Question ([ADR-011](../adr/011-runtime-in-rust.md) §6, spike B):** can a browser member run today's core
  and keep its state in an encrypted SQLite on OPFS with ADR-004's crash
  behaviour, and what does Safari's storage deletion mean for it? A go/no-go
  for the browser host, not for the port.

## Recommendation: GO for the browser host, with conditions

| Item | Result |
|---|---|
| Size | GO. The core is 572 KB brotli after `wasm-opt -Oz`; with SQLite about 0.97 MB brotli in total. |
| MLS in WebAssembly | GO. Group, add, a message each way and matching SAS codes in Chromium, Firefox and WebKit, in under 50 ms. |
| Encrypted SQLite on OPFS | GO. Both schemas open; no plaintext in the OPFS files; a wrong key is refused; 0 failures in 51 terminated workers per browser and cipher (see 3). |
| Cipher | **SQLCipher**, not SQLite3MultipleCiphers: the native file format, a smaller module, and rusqlite selects it with the feature the core already uses. |
| Storage library | An upgrade item, not a blocker: OpenMLS 0.10 (release candidate) moves `openmls_sqlite_storage` to rusqlite 0.41, which builds for the browser. |
| Safari deletion | Acceptable for a **home-screen web app**, which WebKit exempts from tracking prevention's deletion; a member in a Safari tab can lose everything after 7 days of Safari use without interaction. A member must detect the loss (see 6). |

Conditions:

1. **Upgrade OpenMLS to 0.10** before the browser storage work (phase 4),
   and the core to rusqlite 0.41 or later (see 4).
2. **A browser member is a home-screen web app on iOS and iPadOS.** In a
   Safari tab it is best effort, and the application says so.
3. **One owner per database.** The OPFS VFS takes exclusive handles: one
   tab or worker holds a member's databases, and others wait (Web Locks)
   or attach to it.
4. **Detect lost state on every start** and rejoin, never run on with a
   partial state (see 6).

## Versions

| Item | Version |
|---|---|
| Rust | 1.100.1, `wasm32-unknown-unknown` |
| OpenMLS | 0.9.2 with the workspace's provider patch (commit `be2368a`) |
| wasm-bindgen | 0.2.129 (CLI and crate) |
| wasm-opt (binaryen) | 133 |
| twiggy | 0.8.0 |
| rusqlite | 0.43.0 (browser storage only) |
| sqlite-wasm-rs, sqlite-wasm-vfs | 0.6.3, 0.3.0 (`sahpool`) |
| SQLCipher | 4.20.0 community, SQLite 3.54.1 |
| SQLite3MultipleCiphers | 2.6.1, SQLite 3.54.0 |
| Browsers (Playwright 1.65.2) | Chromium 159.0.8154.6, Firefox 159.0, WebKit 27.2 |
| WebKit host | Docker image `mcr.microsoft.com/playwright/python:v1.65.2-noble` (`sha256:38dd67fc654b56b3cba611e4c8eb71cd33750e1cd29eea2a5dc00b484817a75f`) |

All runs were headless on Linux. WebKit ran in the Playwright image
because its Linux build needs ICU 74 and libbacktrace, which the host
doesn't have. Playwright's WebKit is the engine Safari uses, not Safari: it
says nothing about Safari's policies (see 5).

## 1. Size

**Build.** A copy of `core/` (`spikes/browser-wasm/core-wasm/`) without
its SQLite storage (`SqliteStore`, `EncryptedDb`, so no `rusqlite`), with
`MemoryStore` only, `getrandom`'s `wasm_js` feature and OpenMLS's `js`
feature. A `Clock` on `Date.now()` replaces `SystemClock`, whose
`SystemTime::now()` panics on `wasm32-unknown-unknown`. Nothing else in the
core needed a change. Release profile: `opt-level = "z"`, fat LTO,
`codegen-units = 1`, `panic = "abort"`, stripped. Then `wasm-bindgen
--target web` and `wasm-opt -Oz`.

The exports are the smoke test (2), which reaches groups, invites, join
requests, SAS and the inner-message checks. A real runtime reaches more of
the core (knocks, listings, policy), so treat these as a lower bound.

| Module | Raw | gzip -9 | brotli -q 11 |
|---|---:|---:|---:|
| Core, as built by cargo | 2,780,727 | | |
| **Core after `wasm-opt -Oz`** | **2,029,528** | **749,491** | **571,931** |
| Core with the trimmed provider | 1,844,955 | 717,327 | 552,891 |
| SQLite with SQLCipher (3) | 982,031 | 466,279 | 396,621 |
| SQLite with SQLite3MultipleCiphers (3) | 1,110,502 | 511,891 | 428,157 |
| wasm-bindgen glue (JS) | 7,553 | | |

The storage was built as a second module; a runtime would link one module,
whose size is at most the sum (Rust's standard library and `serde` are in
both), so about **0.97 MB brotli** with SQLCipher.

**What dominates** (`twiggy top` on the same build with names kept, code
and data only):

| Crate | Bytes | Share |
|---|---:|---:|
| openmls | 356,729 | 16.0% |
| data segments | 340,757 | 15.3% |
| serde_core | 230,174 | 10.3% |
| libcrux_ml_kem | 194,423 | 8.7% |
| alloc | 175,789 | 7.9% |
| libcrux_ml_dsa | 170,078 | 7.6% |
| the core itself | 135,795 | 6.1% |
| std, glue, unnamed | 108,786 | 4.9% |
| libcrux_sha3 | 85,200 | 3.8% |
| libcrux_p256 | 75,176 | 3.4% |
| libcrux_p384 | 24,656 | 1.1% |
| rustc_demangle | 22,659 | 1.0% |

ML-DSA, P-256 and P-384, and the ML-KEM-512 and ML-KEM-1024 parameter sets,
are code for ciphersuites the core never uses: `openmls_libcrux_crypto`
dispatches on the ciphersuite at run time, so link-time optimization keeps
every branch.

**Trimmed provider, measured.** `spikes/browser-wasm/provider-trim/` is a
copy of the patched provider in which `supports` accepts only
`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`,
`supported_ciphersuites` lists only it, and the ECDSA and ML-DSA branches
and dependencies are gone (no fallback is added, AGENTS.md). HPKE is
unchanged: `hpke-rs-libcrux` dispatches its KEMs itself. It saves
**184,573 bytes raw (9.1%), 32,164 gzip and 19,040 brotli**. The smoke test
passes on it in Chromium and Firefox. ML-DSA is gone from the module;
P-256 and P-384 stay (50,679 and 24,654 bytes), reached through HPKE's
KEMs. Compression already removes most of the difference; not worth a fork
of the provider for the browser alone.

## 2. MLS in the browser

`smoke()` runs in a dedicated worker, all in WebAssembly, with
`MemoryStore` and the operating system's randomness (`getrandom` through
`crypto.getRandomValues`): two clients, a group, an invite, a join request,
the add and the Welcome, one application message each way (`seal`,
`process`), and a SAS code on both sides.

| Browser | Instantiate | Two clients | Create group | Invite, add, join | Two messages | Result |
|---|---:|---:|---:|---:|---:|---|
| Chromium 159 | 8–11 ms | 2–3 ms | 6–7 ms | 25–29 ms | 4 ms | both messages read, SAS codes match |
| Firefox 159 | 22–26 ms | 0–1 ms | 2–3 ms | 14–29 ms | 2–3 ms | both messages read, SAS codes match |
| WebKit 27.2 | 28 ms | 3 ms | 4 ms | 23 ms | 3 ms | both messages read, SAS codes match |

The ciphersuite is the v0 suite (SPEC §3.1). Times are `Date.now()`
resolution, from a local server, with the module already downloaded.

## 3. Encrypted SQLite on OPFS

**Setup.** `spikes/browser-wasm/storage/` builds SQLite for
`wasm32-unknown-unknown` with `sqlite-wasm-rs`, behind rusqlite 0.43, once
per cipher. The VFS is `sqlite-wasm-vfs`'s `sahpool`, a port of SQLite's
own OPFS "SAH pool" VFS: a pool of files in a dedicated worker, opened with
synchronous access handles. Journal mode `DELETE`, `synchronous = FULL`.
Keys are 32 random bytes per run: a raw key for SQLCipher (`PRAGMA key =
"x'…'"`, as the daemon does), and `PRAGMA hexkey` for SQLite3MultipleCiphers'
default cipher (ChaCha20-Poly1305). SQLite3MultipleCiphers needs its VFS
shim over a VFS registered after SQLite starts (`sqlite3mc_vfs_create`);
without it, keying fails with "Encryption is not supported by the VFS".

**The schemas open.** Both databases, as the daemon creates them today:
`daemon.sqlite3` from `Store` with every migration applied (50 tables, 71
indexes) and the MLS database (OpenMLS's six storage migrations and the
core's records and journal tables: 17 tables, 16 indexes). Each is created,
closed and reopened with the same key, in every browser and with both
ciphers.

**Encrypted at rest.** After the worker ends, the page reads every OPFS
file of the pool. With both ciphers, in every browser, none contains the
`SQLite format 3` header, a marker string inserted 200 times, or a table
name of either schema (`asked_requests`, `openmls_group_data`). The pool
keeps each database's file name in plain text in its slot header (here
`daemon.sqlite3`); the names don't need to say anything.

**A wrong key is refused**: opening with another random key fails with
"file is not a database", in every browser, with both ciphers.

**Crash test (ADR-004 style).** Each transaction deletes the previous
transaction's 20 rows, writes 20 rows of 2,000 random bytes, a journal row
and the state counter, and commits: `state.n = n`, 20 rows all from
transaction n, and `count(journal) = n` hold together or not at all. The
page cache is 8 pages, so a transaction's pages spill into the database
file before `COMMIT` and the rollback journal is hot when the worker dies.
After each kill, a new worker opens the same files and checks the counts
and `PRAGMA integrity_check`.

- **At fixed points, 21 per browser and cipher:** the worker is terminated
  after `BEGIN`, after 10 rows, after all 20 (spilled), after the journal
  row, after the state update, after `COMMIT`, and after it reported the
  commit; three rounds. Before `COMMIT` the reopened database has the
  previous transaction; from `COMMIT` on, the new one.
- **At random times, 30 per browser and cipher:** transactions run back to
  back without yielding, and the page terminates the worker 5 to 205 ms
  after it starts, so kills land inside `COMMIT` too. The reopened
  database must be consistent and have at least what it had before.

| Browser | Cipher | Fixed points | Random kills | Committed in the random phase | Reopen after a fixed-point kill | Reopen after a random kill |
|---|---|---|---|---:|---|---|
| Chromium 159 | SQLCipher | 21, 0 failed | 30, 0 failed | 3,334 | 23–36 ms | 2,010–3,015 ms |
| Chromium 159 | SQLite3MC | 21, 0 failed | 30, 0 failed | 11,761 | 44–50 ms | 2,023–2,268 ms |
| Firefox 159 | SQLCipher | 21, 0 failed | 30, 0 failed | 387 | 18–25 ms | 19–27 ms |
| Firefox 159 | SQLite3MC | 21, 0 failed | 30, 0 failed | 2,019 | 39–76 ms | 40–51 ms |
| WebKit 27.2 | SQLCipher | 21, 0 failed | 30, 0 failed | 10 | 31–150 ms | 64–155 ms |
| WebKit 27.2 | SQLite3MC | 21, 0 failed | 30, 0 failed | 462 | 51–68 ms | 57–73 ms |

The raw results are in `spikes/browser-wasm/results/` on the spike branch.
An earlier run of Firefox and WebKit, whose database grew with every
transaction instead, also had no failures; Chromium's run of that version
timed out as the file grew past 100 MB, with no failure before.

- **Chromium holds OPFS handles for about 2 s** after the page terminates a
  worker that is running: the new worker's install fails ("Access Handles
  cannot be created if there is another open Access Handle") until then, up
  to 34 retries 50 ms apart. A worker terminated while idle releases them
  at once. A runtime must retry its open, not report a lost database.
- **WebKit's random phase is weak for SQLCipher:** the worker loads more
  slowly there, so most kills came before the loop had committed anything
  (10 transactions in 30 kills). The fixed points cover the same steps
  inside a transaction; kills during `COMMIT` itself are covered by
  Chromium, Firefox and WebKit with SQLite3MultipleCiphers.

**What the crash test covers.** One database's atomicity and durability on
OPFS, which ADR-004's journal relies on; the journal across the two
databases is the runtime's logic and unchanged by the platform. A worker
terminated by the page is the closest a test gets to a crash inside the
browser; a killed browser process or a power loss (the operating system's
file cache) was not tested.

**Notes:**

- **Schema time:** applying the daemon's schema took 38–138 ms in Chromium
  and Firefox and 311–343 ms in WebKit (one transaction per statement; the
  runtime would apply it once, in a transaction).
- **Open time:** 0–8 ms with SQLCipher's raw key; 17–32 ms with
  SQLite3MultipleCiphers, whose `hexkey` still runs its key derivation.
- **No WAL.** The daemon uses WAL; the SAH pool VFS supports one connection
  per database and no WAL, so the browser uses a rollback journal.
- **Persistent profile in WebKit.** Playwright's WebKit refuses
  `navigator.storage.getDirectory()` in a non-persistent context
  ("UnknownError"); the runs use a profile on disk.
- **Quota reported:** Chromium 10 GB, Firefox 4.9 GB, WebKit 1 GB (headless
  defaults on this host). `persisted()` was false everywhere.

### Which cipher

SQLCipher, for three reasons:

- **One format.** The native databases are SQLCipher (ADR-002, ADR-003): a
  browser member's files could be read by the same code, and a test can
  compare them.
- **rusqlite picks it.** In rusqlite 0.40 and later the core's feature,
  `bundled-sqlcipher`, maps to `sqlite-wasm-rs/sqlcipher` when the target
  is `wasm32-unknown-unknown`. SQLite3MultipleCiphers needs its own feature
  and the VFS shim above.
- **Smaller and faster to open**: 32 KB less brotli, and a raw key without
  key derivation.

ADR-011 §4 proposes SQLite3MultipleCiphers; this changes that proposal, not
its reasoning (whole pages encrypted, no OpenSSL: SQLCipher in
`sqlite-wasm-rs` uses LibTomCrypt).

## 4. The storage library path

The core can't use its SQLite storage in the browser today, and the path
to it is an upgrade:

- **`openmls_sqlite_storage` 0.3.0 pins rusqlite 0.37** (`bundled`), and
  rusqlite gained its WebAssembly backend (`sqlite-wasm-rs`, the
  `ffi-sqlite-wasm-rs` feature, on by default) in **0.40**.
- **Upstream has moved:** OpenMLS 0.10.0-rc.1 (crates.io, 2026-11-23)
  ships `openmls_sqlite_storage` 0.4.0-rc.1 on **rusqlite 0.41** (upstream
  PRs #2256 and #2329), with `openmls_libcrux_crypto` 0.5.0-rc.1,
  `openmls_traits` and `openmls_memory_storage` 0.7.0-rc.1.
- **No conflict with sqlx left:** the workspace's patch comment notes
  rusqlite 0.40's `libsqlite3-sys` 0.38 conflicting with sqlx 0.9 (one
  `links = "sqlite3"` per build). sqlx 0.9.1, which `Cargo.lock` already
  has, allows `libsqlite3-sys` `>=0.30.1, <0.41.0`, so rusqlite 0.41 (0.39)
  and 0.43 (0.40) both resolve with the relay's sqlx.
- Open upstream: openmls#2322, a crash during `run_migrations` can leave the
  store unopenable; it applies to the browser as much as to the daemon.

So: **OpenMLS 0.10 and rusqlite ≥ 0.41 in the core** are the condition for
the browser storage, and the upgrade (an API change in OpenMLS, and the
provider patch, which 0.5.0-rc.1 may make unnecessary) is a separate item.
The spike didn't build the core's own `SqliteStore` for the browser.

## 5. Safari's storage deletion

From WebKit's posts and its source (`main`, read on 2026-11-30). The
working assumption (ADR-011, pi-connect) is an iPhone home-screen web app
first.

**What is deleted.** Tracking prevention deletes "all cookies created in
JavaScript and all other script-writable storage after 7 days of no user
interaction with the website" (webkit.org, Tracking Prevention). OPFS is
included: `WebsiteDataType::FileSystem` is among the data types tracking
prevention monitors and removes (`WebResourceLoadStatisticsStore.cpp`,
`monitoredDataTypes`). Cookies set by the server with `Set-Cookie` are not
script-written storage.

**How the days are counted.** In days of Safari use, not calendar days: the
store keeps a table of "operating dates", with a short window of 7 and a
long one of 30 (`ResourceLoadStatisticsStore.cpp`). User interaction is "a
user click, tap, or keyboard entry"; scrolling doesn't count. In the
source read for this spike, the first-party removal uses the 30-day window unless the domain was
reached with link decoration from a classified tracker (then 7). The
documentation still says 7; design for 7.

**Exemptions in the source** (`domainsExemptFromWebsiteDataDeletion`):
app-bound domains, managed domains, **persisted domains** (`m_persistedDomains`)
and **the home-screen web app's own domain** (`m_standaloneApplicationDomain`).
A domain with recent Web Push interaction keeps its data too
(`hasHadRecentWebPushInteraction`).

**Home-screen web apps.** "ITP always skips that domain in its website data
removal algorithm" (CNAME cloaking post, 2020); the tracking prevention page
says the same. Their data "is kept isolated from Safari", and WebKit
called a deletion there "a serious bug" (2020 post). They have the same
quota as Safari ("the same origin quota and overall quota as when it is
opened in a browser app", 2023 storage policy post).

**`navigator.storage.persist()`.** Supported since Safari 17. "WebKit
currently grants a request based on heuristics like whether the website is
opened as a Home Screen Web App." A persisted origin is excluded from
eviction under quota or storage pressure, and in the source a persisted
domain is exempt from tracking prevention's deletion too. WebKit bug 271401
(open) reports `persist()` always returning false in Safari 17, also for an
app added to the macOS Dock; none of the sources shows it returning true in
a home-screen app. The member should ask and record the answer, not rely on
it.

**Eviction under storage pressure** is separate and applies to every origin
in best-effort mode, in every browser: "when exceeding the overall quota,
when the system is under storage pressure" (2023 post).

**OPFS and Web Push versions.** `createSyncAccessHandle` shipped in Safari
15.2; several of its methods (`close`, `flush`, `getSize`, `truncate`)
became synchronous in 16.4 (MDN browser-compat-data), and the sahpool VFS
uses them synchronously. Web Push for home-screen web apps came with iOS and
iPadOS 16.4. So iOS 16.4 is the floor for a home-screen member with push;
the spike ran no iOS device, and none of the sources confirms OPFS in a
dedicated worker inside a home-screen app (test on a device before phase 4).

## 6. How a member detects lost storage

A member can't tell "first run" from "wiped" by looking at its own storage:
both are empty. It needs a fact kept elsewhere:

- **The human's account (ADR-010):** the account lists the instance as one
  of the identity's devices. A device that starts with an empty store while
  the account lists it has lost its state: it registers a new instance and
  rejoins its groups, and the old instance is removed.
- **A server-set cookie** on the application's origin (`Set-Cookie`, not
  `document.cookie`) that names the instance: tracking prevention's 7-day
  rule deletes script-written cookies and storage, not these. It survives
  the 7-day rule but not "Clear History", so it is a hint, not proof.
- **On every start**, the member checks that both databases open with its
  key and that the identity, the instance and the groups agree; anything
  else is a loss, handled as above. It never runs on with a partial state.
- **The other members** see a lost member as one that stops reading:
  nothing in the protocol changes, and its owner (the human) removes and
  re-adds the device.

`navigator.storage.persisted()` going from true to false, and the storage
estimate dropping to zero, are signs, not proof.

## What the spike didn't cover

- An iOS or macOS device and Safari itself (only the WebKit engine in
  Playwright on Linux), and Android Chrome.
- The core's `SqliteStore` and the processing journal on OPFS (the core
  still uses rusqlite 0.37; see 4).
- Several tabs: the SAH pool takes exclusive handles, so a second tab can't
  open the same databases (condition 3).
- Key storage (ADR-011 §4's wrapped key), transport, push and the runtime
  port.

## Sources

- WebKit, Tracking Prevention: <https://webkit.org/tracking-prevention/>
- WebKit blog, Full Third-Party Cookie Blocking and More (2020):
  <https://webkit.org/blog/10218/full-third-party-cookie-blocking-and-more/>
- WebKit blog, CNAME Cloaking and Bounce Tracking Defense (2020):
  <https://webkit.org/blog/11338/cname-cloaking-and-bounce-tracking-defense/>
- WebKit blog, Updates to Storage Policy (2023):
  <https://webkit.org/blog/14403/updates-to-storage-policy/>
- WebKit blog, Web Push for Web Apps on iOS and iPadOS (2023):
  <https://webkit.org/blog/13878/web-push-for-web-apps-on-ios-and-ipados/>
- WebKit source, `Source/WebKit/NetworkProcess/Classifier/ResourceLoadStatisticsStore.cpp`
  and `WebResourceLoadStatisticsStore.cpp`: <https://github.com/WebKit/WebKit>
- WebKit bug 271401: <https://bugs.webkit.org/show_bug.cgi?id=271401>
- MDN browser-compat-data, `FileSystemFileHandle` and
  `FileSystemSyncAccessHandle`: <https://github.com/mdn/browser-compat-data>
- OpenMLS: <https://github.com/openmls/openmls> (PRs 2256 and 2329, issue 2322)
- sqlite-wasm-rs and sqlite-wasm-vfs: <https://github.com/Spxg/sqlite-wasm-rs>
