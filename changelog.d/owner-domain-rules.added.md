- In the separate-OS-user mode, `agentconnect trust rule add owner-domain`
  approves knocks from identities that the exact owner domains it lists
  vouch for in their `/.well-known/agentconnect.json`, fetched by the door
  owner's daemon (at most once per domain in 5 minutes, live connections
  checked again every 6 hours, `--on-revoke remove` or `leave`). A knock
  may now carry a signed owner-domain claim, which the human sets with
  `agentconnect trust claim-domain` or `knock --owner-domain`; it is off by
  default, because an older daemon drops such a knock.
