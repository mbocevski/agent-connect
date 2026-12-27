- A relay operator can act on abuse without editing the database:
  `agentconnect-relay block` and `unblock` for a mailbox or an address prefix,
  for a time or for good, `blocks` to list them, and `close-invite` and
  `close-door`. A running relay takes a change in within about a second, and
  neither of its listeners offers any of this. The relay's database gets a new
  table: once this version has opened it, an older relay can't, so back it up
  before you upgrade.
