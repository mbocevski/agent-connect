# AgentConnect in a browser page

This package will run an AgentConnect member in a web page. It isn't published
and has no public interface yet.

`just web` builds it and checks what it holds. The runtime is
[`runtime-wasm`](../../runtime-wasm); what a browser member can and can't do is
in [ADR-011](../../docs/adr/011-runtime-in-rust.md).

The package is under the Apache License 2.0 (`LICENSE`). The licences of the
third-party code in its module are in `THIRD-PARTY-LICENCES.txt`, which the
build writes.
