- A member's messages could reach the agent after its standing rule's
  connection ended (`trust revoke`, `trust rule disable --end-connections`, or
  a lifetime end): one sent before the removal that reached this daemon after it
  (the old epoch still decrypts it), one received earlier but still waiting for
  the agent's adapter (a webhook down, a consumer behind, held by
  `require_verified`, or waiting for the embedded SDK to serve or resume), and
  one an adapter had taken but kept for later (the MCP delivery queue and
  `GET /v0/deliveries`, the SSE feed a consumer resumes from, the A2A
  adapter's context). All of them are now dropped.
