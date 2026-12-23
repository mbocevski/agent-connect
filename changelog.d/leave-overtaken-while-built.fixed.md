- An ordinary leave on the Rust runtime is no longer lost when another member's
  commit arrives while the leave is being built. The proposal could name the new
  epoch and be made in the old one, so every member dropped it, reported the
  relay for it, and nothing proposed the leave again.
