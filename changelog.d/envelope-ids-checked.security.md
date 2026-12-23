- A received envelope whose `msg_id` or `group_id` isn't 16 bytes in base64url
  is dropped as malformed and acknowledged. Before, up to 64 characters of any
  kind passed, control and bidirectional ones included, and could reach
  events, adapters and `--json` output.
