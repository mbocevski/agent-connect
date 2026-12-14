- A commit whose build meets a failure the core says may pass (storage,
  keys, randomness, an internal failure, or a panic) is tried again on the
  outbox's backoff with its change kept, up to the row's tries; it used to
  fail at once, so a storage hiccup could drop a cadence Update, a removal
  or a policy change. One that keeps failing fails the row once the tries
  run out, so it never holds the group's later commits. A refusal still
  fails the change at once.
