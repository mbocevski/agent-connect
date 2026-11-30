- A member's messages could reach the agent after its standing rule's
  connection ended (`trust revoke`, `trust rule disable --end-connections`, or
  a lifetime end): one sent before the removal that reached this daemon after it
  (the old epoch still decrypts it), and one received earlier but still waiting
  for the agent's adapter (a webhook down, a consumer behind, or held by
  `require_verified`). Both are now dropped.
