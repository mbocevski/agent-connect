- A short code comparison no longer withdraws its commitment after the relay
  refused the message that opened it: the relay has had that message, so the
  nonce counts as used, also after a restart.
