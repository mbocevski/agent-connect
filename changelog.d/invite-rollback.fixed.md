- An invite whose registration failed after the relay took it is revoked at the
  relay, so its link doesn't work for an invite the daemon no longer tracks. If
  the revoke fails too, the next connect revokes it.
