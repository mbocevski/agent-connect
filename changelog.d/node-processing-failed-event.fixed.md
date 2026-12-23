- On the Rust runtime, a message that can't be handled for now (a locked
  keyring, a failing disk) raises the `processing_failed` event again, not only
  a log line, and a message that failed after its last try or that waits for
  the keyring gives the documented reason, `RetriesExhausted` or
  `KeystoreError`.
