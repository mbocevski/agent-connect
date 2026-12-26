//! The AgentConnect runtime as WebAssembly, for a browser member (ADR-011,
//! phase 4).
//!
//! It builds `agentconnect-runtime` without its `native` feature but with
//! its `sqlite` one, and the core with its `sqlite` feature, whose SQLite
//! and SQLCipher are `sqlite-wasm-rs`'s here, for `wasm32-unknown-unknown`,
//! and exposes them to JavaScript through `wasm-bindgen`. What it exposes grows
//! with the port: for now, a member's identity from the runtime's keystore
//! seam and a group from the core, which is what the smoke test in
//! `tests/smoke.mjs` checks; the browser's transport, timer and spawner
//! for the relay client (`transport`, checked by `tests/transport.mjs`);
//! and the browser's keystore and the host's gate on it (`keystore`,
//! `host`, checked by `tests/keystore.mjs`); and the browser's storage,
//! both databases as SQLCipher files on OPFS (`storage`, checked by
//! `tests/storage.mjs` and, on OPFS, by the headless-browser set). The node
//! opens and runs on them (`node`), but nothing the shipped module exports
//! opens one yet: only the test exports do (`tests/node.mjs`).
//!
//! On any other target this crate is empty, so the native workspace builds
//! it without its browser dependencies.

#[cfg(target_arch = "wasm32")]
mod browser;
#[cfg(target_arch = "wasm32")]
pub mod end;
#[cfg(target_arch = "wasm32")]
pub mod host;
#[cfg(target_arch = "wasm32")]
pub mod keystore;
#[cfg(target_arch = "wasm32")]
pub mod node;
#[cfg(target_arch = "wasm32")]
pub mod storage;
#[cfg(all(target_arch = "wasm32", feature = "testing"))]
mod testing;
#[cfg(target_arch = "wasm32")]
pub mod transport;
