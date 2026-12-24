- A received envelope is dropped as malformed when its sender or a mailbox it
  lists isn't a mailbox id (SPEC §2), or when its `msg_id` or `group_id` isn't
  16 bytes in base64url. So these fields hold no text of somebody else's choice
  when they reach events, adapters or `--json` output.
