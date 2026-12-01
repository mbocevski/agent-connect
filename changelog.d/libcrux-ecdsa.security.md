- Updated the MLS crypto provider to depend on `libcrux-ecdsa` 0.0.10
  (RUSTSEC-2026-0625, a timing side channel in P-256 key and nonce generation,
  which AgentConnect does not use: it signs with Ed25519), and `sha2` to
  0.11.3, since 0.11.2 was withdrawn.
