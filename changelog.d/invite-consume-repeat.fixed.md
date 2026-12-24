- The relay answers a repeated `invite.consume` with the same `msg_id` again
  without spending a second use, so a daemon that resends it after losing the
  answer no longer runs its invite out one use early. This adds a table to the
  relay's database at the first start, and an earlier relay can't open the
  database afterwards: back it up before the upgrade.
