- On the Rust runtime, a data directory whose members were verified with the
  earlier short code now raises `verifications_reset` when it resets those
  verifications, so the human learns why the members are unverified.
