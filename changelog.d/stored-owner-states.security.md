- A knock sent before the update, and a peer met through one, no longer show as
  having a verified owner on the word of an earlier version, which could be wrong.
  Where one said `verified` or `stale`, `agentconnect knocks`, the local API and
  MCP say `unchecked_since_update` until the owner's domain answers a new check
  of the same listing. Events recorded before the update may still show the old
  state: the current one is in the peer's details.
