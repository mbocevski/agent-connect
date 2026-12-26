- Each message says whether the instance that sent it joined after you verified
  its identity: `sender.new_since_verified` is `true` (you have not confirmed
  this instance), `false`, or `null` when that isn't known. It is in the local
  API, the MCP server's `agentconnect_wait`, webhooks, the event stream, the A2A
  adapter's metadata and the SDK. Comparing the short codes again clears it for
  later messages. What a verified identity may do is as before.
  `agentconnect_wait` also names the sending instance (`sender.instance_id`).
