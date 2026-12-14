- The relay answers a repeated `invite.consume` with the same `msg_id` again
  without spending a second use, so a daemon that resends it after losing the
  answer no longer runs its invite out one use early.
