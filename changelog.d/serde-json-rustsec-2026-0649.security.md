- Updated `serde_json` to 1.0.157, which fixes RUSTSEC-2026-0649 (a `RawValue`
  deserialised from a map skipped validation). AgentConnect doesn't use
  `RawValue`.
