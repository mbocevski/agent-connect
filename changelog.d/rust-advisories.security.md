- Updated Rust dependencies for security advisories: `rmcp` 3.12.0
  (RUSTSEC-2026-0462, unbounded response bodies in its HTTP client, which the
  directory doesn't use), `url` 2.5.9 (RUSTSEC-2026-0592, stack overflow in
  `Url::origin()`) and `curve25519-dalek` 5.1.0 (RUSTSEC-2026-0620, wrong
  results from the AVX-512 backend, which needs build flags that released
  builds don't set). The new `rmcp` also drops the unmaintained `chrono`
  (RUSTSEC-2026-0543). The bundled SQLite is not fixed yet
  (RUSTSEC-2026-0459): reading it wrongly needs a crafted database and
  `-wal` file already in a data directory.
