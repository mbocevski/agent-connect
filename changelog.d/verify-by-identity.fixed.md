- Commands that take a group member (`verify`, `unverify`, `remove`, `group
  transfer`, `group role`, `group succession vote`, `trust revoke` and
  `withdraw-removal`) match by identity, then by fingerprint or 16-digit short
  id, and by display name only when the argument has neither form and one
  member has that name, while `verify`, `remove` and `group transfer` show the
  short id.
